import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import dotenv from 'dotenv';
import express from 'express';
import type { NextFunction, Request, Response } from 'express';
import { createServer as createViteServer } from 'vite';
import { DEFAULT_STORE_CONFIG, SEED_PRODUCTS } from './src/data/seedProducts.ts';
import type { BloomeCategoryId, BloomeOrder, BloomeProduct, StoreConfig } from './src/types/bloome.ts';

dotenv.config();

interface DatabaseShape {
  adminHash: string | null;
  config: StoreConfig;
  products: BloomeProduct[];
  orders: BloomeOrder[];
}

const DATA_DIR = path.resolve(process.cwd(), 'data');
const DB_FILE = path.resolve(DATA_DIR, 'bloome-db.json');

if (!DB_FILE.startsWith(DATA_DIR + path.sep)) {
  throw new Error('Invalid database file path');
}

function hashPasscode(passcode: string, salt?: string): string {
  const usedSalt = salt ?? crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(passcode, usedSalt, 64).toString('hex');
  return `${usedSalt}:${derived}`;
}

function verifyPasscode(passcode: string, storedHash: string): boolean {
  const parts = storedHash.split(':');
  if (parts.length !== 2) return false;
  const [salt, keyHex] = parts;
  const derived = crypto.scryptSync(passcode, salt, 64);
  const keyBuf = Buffer.from(keyHex, 'hex');
  if (derived.length !== keyBuf.length) return false;
  return crypto.timingSafeEqual(derived, keyBuf);
}

function loadDatabase(): DatabaseShape {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  if (!fs.existsSync(DB_FILE)) {
    const initial: DatabaseShape = {
      adminHash: null,
      config: DEFAULT_STORE_CONFIG,
      products: SEED_PRODUCTS,
      orders: [],
    };
    fs.writeFileSync(DB_FILE, JSON.stringify(initial, null, 2), 'utf-8');
    return initial;
  }
  try {
    const raw = fs.readFileSync(DB_FILE, 'utf-8');
    const parsed = JSON.parse(raw) as Partial<DatabaseShape>;
    const seedById = new Map(SEED_PRODUCTS.map((p) => [p.id, p]));
    let backfilled = false;
    const products =
      Array.isArray(parsed.products) && parsed.products.length > 0
        ? parsed.products.map((prod) => {
            if (!prod.image) {
              const seedMatch = seedById.get(prod.id);
              if (seedMatch?.image) {
                backfilled = true;
                return {
                  ...prod,
                  image: seedMatch.image,
                  imageAlt: seedMatch.imageAlt,
                  visualVariant: 'photo' as const,
                };
              }
            }
            return prod;
          })
        : SEED_PRODUCTS;

    const loaded: DatabaseShape = {
      adminHash: typeof parsed.adminHash === 'string' ? parsed.adminHash : null,
      config: { ...DEFAULT_STORE_CONFIG, ...(parsed.config ?? {}) },
      products,
      orders: Array.isArray(parsed.orders) ? parsed.orders : [],
    };
    if (backfilled) {
      fs.writeFileSync(DB_FILE, JSON.stringify(loaded, null, 2), 'utf-8');
    }
    return loaded;
  } catch {
    const fallback: DatabaseShape = {
      adminHash: null,
      config: DEFAULT_STORE_CONFIG,
      products: SEED_PRODUCTS,
      orders: [],
    };
    fs.writeFileSync(DB_FILE, JSON.stringify(fallback, null, 2), 'utf-8');
    return fallback;
  }
}

function saveDatabase(db: DatabaseShape): void {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2), 'utf-8');
}

function sanitizeImageUrl(url: unknown): string {
  if (typeof url !== 'string') return '';
  const trimmed = url.trim();
  if (trimmed === '') return '';
  if (
    trimmed.startsWith('/assets/') ||
    trimmed.startsWith('/src/assets/') ||
    trimmed.startsWith('https://') ||
    trimmed.startsWith('http://')
  ) {
    return trimmed;
  }
  return '';
}

function sanitizeText(value: unknown, maxLen: number): string {
  if (typeof value !== 'string') return '';
  return value.trim().slice(0, maxLen);
}

const VALID_CATEGORIES = new Set<BloomeCategoryId>([
  'buket-bunga',
  'buket-uang',
  'buket-snack',
  'buket-buah',
]);

const CATEGORY_LABELS: Record<BloomeCategoryId, string> = {
  'buket-bunga': 'Buket Bunga',
  'buket-uang': 'Buket Uang',
  'buket-snack': 'Buket Snack',
  'buket-buah': 'Buket Buah',
};

// In-memory admin sessions (token -> expiresAt ms)
const adminSessions = new Map<string, number>();
const SESSION_TTL_MS = 1000 * 60 * 60 * 8;

function issueSessionToken(): string {
  const token = crypto.randomBytes(32).toString('hex');
  adminSessions.set(token, Date.now() + SESSION_TTL_MS);
  return token;
}

function isValidAdminSession(req: Request): boolean {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) return false;
  const token = authHeader.slice('Bearer '.length).trim();
  const expiresAt = adminSessions.get(token);
  if (!expiresAt) return false;
  if (Date.now() > expiresAt) {
    adminSessions.delete(token);
    return false;
  }
  return true;
}

function requireAdmin(req: Request, res: Response, next: NextFunction): void {
  if (!isValidAdminSession(req)) {
    res.status(401).json({ error: 'Sesi admin diperlukan. Silakan masuk terlebih dahulu.' });
    return;
  }
  next();
}

async function startServer(): Promise<void> {
  const app = express();
  app.use(express.json({ limit: '1mb' }));

  const db = loadDatabase();

  // Admin auth status & login/claim
  app.get('/api/admin/status', (req, res) => {
    const envPasscode = (process.env.BLOOME_ADMIN_PASSCODE ?? '').trim();
    const isConfigured = envPasscode.length > 0 || db.adminHash !== null;
    const authenticated = isValidAdminSession(req);
    res.json({ isConfigured, authenticated });
  });

  app.post('/api/admin/claim', (req, res) => {
    const envPasscode = (process.env.BLOOME_ADMIN_PASSCODE ?? '').trim();
    if (envPasscode.length > 0 || db.adminHash !== null) {
      res.status(409).json({ error: 'Kata sandi admin sudah dikonfigurasi.' });
      return;
    }
    const passcode = sanitizeText(req.body?.passcode, 100);
    if (passcode.length < 4) {
      res.status(400).json({ error: 'Kata sandi minimal 4 karakter.' });
      return;
    }
    db.adminHash = hashPasscode(passcode);
    saveDatabase(db);
    const token = issueSessionToken();
    res.json({ token });
  });

  app.post('/api/admin/login', (req, res) => {
    const passcode = sanitizeText(req.body?.passcode, 100);
    const envPasscode = (process.env.BLOOME_ADMIN_PASSCODE ?? '').trim();

    let valid = false;
    if (envPasscode.length > 0) {
      const a = Buffer.from(passcode);
      const b = Buffer.from(envPasscode);
      valid = a.length === b.length && crypto.timingSafeEqual(a, b);
    } else if (db.adminHash) {
      valid = verifyPasscode(passcode, db.adminHash);
    }

    if (!valid) {
      res.status(401).json({ error: 'Kata sandi admin tidak sesuai.' });
      return;
    }

    const token = issueSessionToken();
    res.json({ token });
  });

  app.post('/api/admin/logout', (req, res) => {
    const authHeader = req.headers.authorization;
    if (authHeader && authHeader.startsWith('Bearer ')) {
      const token = authHeader.slice('Bearer '.length).trim();
      adminSessions.delete(token);
    }
    res.json({ ok: true });
  });

  // Public Store Config & Products
  app.get('/api/config', (_req, res) => {
    res.json(db.config);
  });

  app.put('/api/config', requireAdmin, (req, res) => {
    const rawWa = sanitizeText(req.body?.whatsappNumber, 30).replace(/[^0-9]/g, '');
    const normalizedWa = rawWa.startsWith('0') ? `62${rawWa.slice(1)}` : rawWa;

    db.config = {
      storeName: sanitizeText(req.body?.storeName, 60) || db.config.storeName,
      tagline: sanitizeText(req.body?.tagline, 100) || db.config.tagline,
      whatsappNumber: normalizedWa,
      instagramHandle: sanitizeText(req.body?.instagramHandle, 60) || db.config.instagramHandle,
      email: sanitizeText(req.body?.email, 80) || db.config.email,
      studioAddress: sanitizeText(req.body?.studioAddress, 180) || db.config.studioAddress,
      operatingHours: sanitizeText(req.body?.operatingHours, 80) || db.config.operatingHours,
    };
    saveDatabase(db);
    res.json(db.config);
  });

  app.get('/api/products', (_req, res) => {
    res.json(db.products);
  });

  app.post('/api/products', requireAdmin, (req, res) => {
    const name = sanitizeText(req.body?.name, 100);
    const category = req.body?.category as BloomeCategoryId;
    const price = Number(req.body?.price);
    const stock = Number(req.body?.stock);

    if (!name || !VALID_CATEGORIES.has(category)) {
      res.status(400).json({ error: 'Nama produk dan kategori valid wajib diisi.' });
      return;
    }
    if (!Number.isFinite(price) || price < 0 || !Number.isFinite(stock) || stock < 0) {
      res.status(400).json({ error: 'Harga dan stok harus berupa angka positif.' });
      return;
    }

    const baseSlug = name
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-|-$/g, '');
    const uniqueSuffix = crypto.randomBytes(2).toString('hex');
    const id = `${baseSlug || 'produk'}-${uniqueSuffix}`;
    const safeImage = sanitizeImageUrl(req.body?.image);
    const badgeRaw = req.body?.badge;
    const badge = badgeRaw === 'Best Seller' || badgeRaw === 'New Arrival' ? badgeRaw : null;

    const newProduct: BloomeProduct = {
      id,
      slug: id,
      name,
      category,
      categoryLabel: CATEGORY_LABELS[category],
      price: Math.round(price),
      stock: Math.floor(stock),
      shortDescription:
        sanitizeText(req.body?.shortDescription, 180) ||
        'Rangkaian buket pilihan Bloome untuk momen spesial Anda.',
      description:
        sanitizeText(req.body?.description, 800) ||
        sanitizeText(req.body?.shortDescription, 180) ||
        'Dirangkai dengan penuh perhatian oleh tim Bloome.',
      image: safeImage,
      imageAlt: `${name} — produk Bloome`,
      visualVariant: safeImage ? 'photo' : category === 'buket-uang' ? 'money-minimal' : category === 'buket-snack' ? 'snack-choco' : 'fruit-mix',
      isReferencePhoto: true,
      isCustomProduct: Boolean(req.body?.isCustomProduct),
      badge,
      popularity: 85,
      highlights: ['Dirangkai dengan rapi', 'Gratis kartu ucapan Bloome'],
    };

    db.products.unshift(newProduct);
    saveDatabase(db);
    res.status(201).json(newProduct);
  });

  app.put('/api/products/:id', requireAdmin, (req, res) => {
    const id = sanitizeText(req.params.id, 100);
    const idx = db.products.findIndex((p) => p.id === id);
    if (idx === -1) {
      res.status(404).json({ error: 'Produk tidak ditemukan.' });
      return;
    }

    const existing = db.products[idx];
    const nextCategory = VALID_CATEGORIES.has(req.body?.category as BloomeCategoryId)
      ? (req.body.category as BloomeCategoryId)
      : existing.category;
    const nextPrice = req.body?.price !== undefined ? Number(req.body.price) : existing.price;
    const nextStock = req.body?.stock !== undefined ? Number(req.body.stock) : existing.stock;

    if (!Number.isFinite(nextPrice) || nextPrice < 0 || !Number.isFinite(nextStock) || nextStock < 0) {
      res.status(400).json({ error: 'Harga dan stok tidak valid.' });
      return;
    }

    const nextImage =
      req.body?.image !== undefined ? sanitizeImageUrl(req.body.image) : existing.image;
    const badgeRaw = req.body?.badge;
    const nextBadge =
      badgeRaw === undefined
        ? existing.badge
        : badgeRaw === 'Best Seller' || badgeRaw === 'New Arrival'
          ? badgeRaw
          : null;

    const updated: BloomeProduct = {
      ...existing,
      name: sanitizeText(req.body?.name, 100) || existing.name,
      category: nextCategory,
      categoryLabel: CATEGORY_LABELS[nextCategory],
      price: Math.round(nextPrice),
      stock: Math.floor(nextStock),
      shortDescription:
        sanitizeText(req.body?.shortDescription, 180) || existing.shortDescription,
      description: sanitizeText(req.body?.description, 800) || existing.description,
      image: nextImage,
      visualVariant: nextImage ? 'photo' : existing.visualVariant === 'photo' ? 'money-minimal' : existing.visualVariant,
      badge: nextBadge,
    };

    db.products[idx] = updated;
    saveDatabase(db);
    res.json(updated);
  });

  app.delete('/api/products/:id', requireAdmin, (req, res) => {
    const id = sanitizeText(req.params.id, 100);
    const prevLen = db.products.length;
    db.products = db.products.filter((p) => p.id !== id);
    if (db.products.length === prevLen) {
      res.status(404).json({ error: 'Produk tidak ditemukan.' });
      return;
    }
    saveDatabase(db);
    res.json({ ok: true });
  });

  // Orders: public submit (with server stock validation & subtotal recalculation), admin view
  app.get('/api/orders', requireAdmin, (_req, res) => {
    res.json(db.orders);
  });

  app.post('/api/orders', (req, res) => {
    const customerName = sanitizeText(req.body?.customerName, 100);
    const whatsapp = sanitizeText(req.body?.whatsapp, 30);
    const address = sanitizeText(req.body?.address, 300);
    const deliveryDate = sanitizeText(req.body?.deliveryDate, 30);
    const notes = sanitizeText(req.body?.notes, 300);
    const items = Array.isArray(req.body?.items) ? req.body.items : [];

    if (!customerName || !whatsapp || !address || !deliveryDate || items.length === 0) {
      res.status(400).json({ error: 'Data pengiriman dan item pesanan wajib lengkap.' });
      return;
    }

    let computedSubtotal = 0;
    const sanitizedItems = [];
    for (const rawItem of items) {
      const qty = Math.max(1, Math.min(50, Math.floor(Number(rawItem?.quantity) || 1)));
      const unitPrice = Math.max(0, Math.round(Number(rawItem?.unitPrice) || 0));
      const productId = sanitizeText(rawItem?.productId, 100);
      computedSubtotal += unitPrice * qty;

      const prod = db.products.find((p) => p.id === productId);
      if (prod && prod.stock > 0) {
        prod.stock = Math.max(0, prod.stock - qty);
      }

      sanitizedItems.push({
        cartKey: sanitizeText(rawItem?.cartKey, 200),
        productId,
        name: sanitizeText(rawItem?.name, 120) || 'Buket Bloome',
        category: VALID_CATEGORIES.has(rawItem?.category) ? rawItem.category : 'buket-bunga',
        image: sanitizeImageUrl(rawItem?.image),
        visualVariant: sanitizeText(rawItem?.visualVariant, 40) || 'photo',
        sizeLabel: sanitizeText(rawItem?.sizeLabel, 60) || 'Reguler',
        wrappingName: sanitizeText(rawItem?.wrappingName, 60) || 'Soft Pink',
        ribbonName: sanitizeText(rawItem?.ribbonName, 60) || undefined,
        decorations: Array.isArray(rawItem?.decorations)
          ? rawItem.decorations.slice(0, 6).map((d: unknown) => sanitizeText(d, 60)).filter(Boolean)
          : [],
        greetingCard: sanitizeText(rawItem?.greetingCard, 250) || undefined,
        customBrief: sanitizeText(rawItem?.customBrief, 400) || undefined,
        unitPrice,
        quantity: qty,
      });
    }

    const shippingFee = computedSubtotal >= 500000 ? 0 : 25000;
    const orderNumber = `BLM-${Math.floor(1000 + Math.random() * 9000)}`;
    const newOrder: BloomeOrder = {
      id: crypto.randomUUID(),
      orderNumber,
      customerName,
      whatsapp,
      address,
      deliveryDate,
      notes: notes || undefined,
      items: sanitizedItems as BloomeOrder['items'],
      subtotal: computedSubtotal,
      shippingFee,
      total: computedSubtotal + shippingFee,
      createdAt: new Date().toISOString(),
    };

    db.orders.unshift(newOrder);
    saveDatabase(db);
    res.status(201).json({ order: newOrder, products: db.products });
  });

  // Mount Vite or static dist
  if (process.env.NODE_ENV === 'production') {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('/{*splat}', (_req, res) => {
      res.sendFile(path.resolve(distDir, 'index.html'));
    });
  } else {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  const port = Number(process.env.PORT) || 3000;
  app.listen(port, '0.0.0.0', () => {
    console.log(`BLOOME server running on http://0.0.0.0:${port}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start BLOOME server:', err);
  process.exit(1);
});
