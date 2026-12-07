
require("dotenv").config();

const express = require("express");
const helmet = require("helmet");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");
const { Pool } = require("pg");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;

// =================================
// الاتصال بقاعدة البيانات
// =================================

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL &&
    !process.env.DATABASE_URL.includes("localhost")
      ? { rejectUnauthorized: false }
      : false
});

app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors({ origin: true, credentials: true }));

app.use(express.json({
  limit: "1mb",
  verify: (req, res, buf) => {
    req.rawBody = Buffer.from(buf);
  }
}));

app.use(express.urlencoded({ extended: false }));

app.use(express.static(path.join(__dirname, "public")));

const asyncRoute = fn =>
  (req, res, next) =>
    Promise.resolve(fn(req, res, next)).catch(next);

// =================================
// المصادقة والصلاحيات
// =================================

function tokenFor(user) {
  return jwt.sign(
    {
      sub: String(user.id),
      role: user.role,
      email: user.email
    },
    process.env.JWT_SECRET,
    { expiresIn: "7d" }
  );
}

function auth(req, res, next) {
  const token =
    (req.headers.authorization || "").replace(/^Bearer\s+/i, "") ||
    req.cookies?.bor_token;

  if (!token) {
    return res.status(401).json({
      error: "يلزم تسجيل الدخول"
    });
  }

  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({
      error: "انتهت الجلسة، سجل الدخول مجدداً"
    });
  }
}

function admin(req, res, next) {
  auth(req, res, () => {
    if (req.user.role === "admin") {
      return next();
    }

    return res.status(403).json({
      error: "غير مصرح"
    });
  });
}

// =================================
// تهيئة قاعدة البيانات
// =================================

async function initDb() {
  if (!process.env.DATABASE_URL) {
    throw new Error("DATABASE_URL غير مضبوط في Render");
  }

  if (!process.env.JWT_SECRET) {
    throw new Error("JWT_SECRET غير مضبوط في Render");
  }

  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY,
      name TEXT NOT NULL,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'customer',
      points BIGINT NOT NULL DEFAULT 0,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS products (
      id BIGSERIAL PRIMARY KEY,
      name TEXT NOT NULL,
      description TEXT DEFAULT '',
      category TEXT DEFAULT 'عام',
      price NUMERIC(12,2) NOT NULL CHECK(price >= 0),
      currency TEXT NOT NULL DEFAULT 'DZD',
      image_url TEXT DEFAULT '',
      stock INTEGER NOT NULL DEFAULT 0,
      active BOOLEAN NOT NULL DEFAULT TRUE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS orders (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT REFERENCES users(id),
      customer_name TEXT NOT NULL,
      phone TEXT NOT NULL,
      address TEXT NOT NULL,
      country TEXT NOT NULL DEFAULT 'DZ',
      payment_method TEXT NOT NULL,
      payment_status TEXT NOT NULL DEFAULT 'pending',
      order_status TEXT NOT NULL DEFAULT 'new',
      total NUMERIC(12,2) NOT NULL,
      currency TEXT NOT NULL DEFAULT 'DZD',
      items JSONB NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS adgem_conversions (
      id BIGSERIAL PRIMARY KEY,
      conversion_id TEXT UNIQUE NOT NULL,
      user_id BIGINT REFERENCES users(id),
      amount BIGINT NOT NULL,
      payout NUMERIC(12,4),
      offer_name TEXT,
      payload JSONB,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);

  // ترقية حساب المدير الموجود أو إنشاء حساب جديد
  if (process.env.ADMIN_EMAIL && process.env.ADMIN_PASSWORD) {
    const adminEmail = String(process.env.ADMIN_EMAIL)
      .trim()
      .toLowerCase();

    const exists = await pool.query(
      "SELECT id FROM users WHERE lower(email)=$1",
      [adminEmail]
    );

    if (exists.rowCount > 0) {
      await pool.query(
        "UPDATE users SET role='admin' WHERE lower(email)=$1",
        [adminEmail]
      );

      console.log("تم تحديث صلاحية حساب المدير.");
    } else {
      const hash = await bcrypt.hash(
        String(process.env.ADMIN_PASSWORD),
        12
      );

      await pool.query(
        `INSERT INTO users(name,email,password_hash,role)
         VALUES($1,$2,$3,'admin')`,
        ["BOR SHOP Admin", adminEmail, hash]
      );

      console.log("تم إنشاء حساب المدير.");
    }
  } else {
    console.log("بيانات المدير غير مكتملة.");
  }

  // إضافة المنتجات التجريبية إذا كان الجدول فارغاً فقط
  const count = await pool.query(
    "SELECT COUNT(*)::int AS n FROM products"
  );

  if (count.rows[0].n === 0) {
    const demo = [
      [
        "سماعات لاسلكية",
        "سماعات يومية بصوت واضح",
        "إلكترونيات",
        4500,
        "DZD",
        "https://images.unsplash.com/photo-1505740420928-5e560c06d30e?w=900",
        25
      ],
      [
        "ساعة ذكية",
        "ساعة لمتابعة النشاط والإشعارات",
        "إلكترونيات",
        7800,
        "DZD",
        "https://images.unsplash.com/photo-1523275335684-37898b6baf30?w=900",
        12
      ],
      [
        "حقيبة عملية",
        "حقيبة أنيقة للاستخدام اليومي",
        "موضة",
        3200,
        "DZD",
        "https://images.unsplash.com/photo-1553062407-98eeb64c6a62?w=900",
        18
      ],
      [
        "مصباح مكتبي",
        "إضاءة مريحة للمكتب والمنزل",
        "المنزل",
        2100,
        "DZD",
        "https://images.unsplash.com/photo-1507473885765-e6ed057f782c?w=900",
        30
      ]
    ];

    for (const p of demo) {
      await pool.query(
        `INSERT INTO products
         (name,description,category,price,currency,image_url,stock)
         VALUES($1,$2,$3,$4,$5,$6,$7)`,
        p
      );
    }
  }

  console.log("Database initialized.");
}

// =================================
// فحص الخدمة والإعدادات
// =================================

app.get("/api/health", (req, res) => {
  res.json({
    ok: true,
    app: "BOR SHOP",
    version: "1.0.0"
  });
});

app.get("/api/config", (req, res) => {
  res.json({
    storeName: "BOR SHOP",
    adgemEnabled: Boolean(
      process.env.ADGEM_APP_ID &&
      process.env.ADGEM_WALL_URL
    ),
    adgemAppId: process.env.ADGEM_APP_ID || "",
    electronicPaymentEnabled: Boolean(
      process.env.PAYMENT_PROVIDER_URL
    ),
    currencies: ["DZD", "USD", "EUR"]
  });
});

// =================================
// إنشاء حساب
// =================================

app.post("/api/auth/register", asyncRoute(async (req, res) => {
  const name = String(req.body.name || "").trim();
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");

  if (!name || !email || password.length < 8) {
    return res.status(400).json({
      error: "أدخل الاسم والبريد وكلمة مرور من 8 أحرف على الأقل"
    });
  }

  const hash = await bcrypt.hash(password, 12);

  try {
    const result = await pool.query(
      `INSERT INTO users(name,email,password_hash)
       VALUES($1,$2,$3)
       RETURNING id,name,email,role,points`,
      [name, email, hash]
    );

    const user = result.rows[0];

    res.status(201).json({
      token: tokenFor(user),
      user
    });

  } catch (error) {
    if (error.code === "23505") {
      return res.status(409).json({
        error: "البريد مسجل مسبقاً"
      });
    }

    throw error;
  }
}));

// =================================
// تسجيل الدخول
// =================================

app.post("/api/auth/login", asyncRoute(async (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");

  const result = await pool.query(
    `SELECT id,name,email,password_hash,role,points
     FROM users WHERE lower(email)=$1`,
    [email]
  );

  if (!result.rowCount) {
    return res.status(401).json({
      error: "البريد أو كلمة المرور غير صحيحة"
    });
  }

  const user = result.rows[0];

  const valid = await bcrypt.compare(
    password,
    user.password_hash
  );

  if (!valid) {
    return res.status(401).json({
      error: "البريد أو كلمة المرور غير صحيحة"
    });
  }

  delete user.password_hash;

  res.json({
    token: tokenFor(user),
    user
  });
}));

// =================================
// معلومات المستخدم
// =================================

app.get("/api/me", auth, asyncRoute(async (req, res) => {
  const result = await pool.query(
    `SELECT id,name,email,role,points
     FROM users WHERE id=$1`,
    [req.user.sub]
  );

  if (!result.rowCount) {
    return res.status(404).json({
      error: "المستخدم غير موجود"
    });
  }

  res.json({ user: result.rows[0] });
}));

// =================================
// المنتجات للمتجر
// =================================

app.get("/api/products", asyncRoute(async (req, res) => {
  const search = String(req.query.q || "").slice(0, 80);
  const category = String(req.query.category || "");

  const args = [];
  let where = "active=TRUE";

  if (search) {
    args.push("%" + search + "%");
    where +=
      " AND (name ILIKE $" + args.length +
      " OR description ILIKE $" + args.length + ")";
  }

  if (category && category !== "الكل") {
    args.push(category);
    where += " AND category=$" + args.length;
  }

  const result = await pool.query(
    `SELECT id,name,description,category,price,currency,
            image_url,stock
     FROM products
     WHERE ${where}
     ORDER BY created_at DESC`,
    args
  );

  res.json({ products: result.rows });
}));

// =================================
// التصنيفات
// =================================

app.get("/api/categories", asyncRoute(async (req, res) => {
  const result = await pool.query(
    `SELECT DISTINCT category
     FROM products
     WHERE active=TRUE
     ORDER BY category`
  );

  res.json({
    categories: [
      "الكل",
      ...result.rows.map(item => item.category)
    ]
  });
}));

// =================================
// إنشاء طلب
// =================================

app.post("/api/orders", auth, asyncRoute(async (req, res) => {
  const {
    items,
    customerName,
    phone,
    address,
    country = "DZ",
    paymentMethod = "cod"
  } = req.body || {};

  if (
    !Array.isArray(items) ||
    !items.length ||
    !customerName ||
    !phone ||
    !address
  ) {
    return res.status(400).json({
      error: "أكمل بيانات التوصيل والسلة"
    });
  }

  if (paymentMethod !== "cod") {
    return res.status(503).json({
      error: "الدفع الإلكتروني غير مفعّل حالياً. اختر الدفع عند الاستلام."
    });
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    let total = 0;
    const safeItems = [];

    for (const item of items) {
      const id = Number(item.productId);
      const qty = Math.floor(Number(item.quantity));

      if (
        !Number.isInteger(id) ||
        id <= 0 ||
        !Number.isInteger(qty) ||
        qty <= 0 ||
        qty > 20
      ) {
        throw new Error("بيانات المنتج أو الكمية غير صحيحة");
      }

      const result = await client.query(
        `SELECT id,name,price,currency,stock
         FROM products
         WHERE id=$1 AND active=TRUE
         FOR UPDATE`,
        [id]
      );

      if (!result.rowCount || result.rows[0].stock < qty) {
        throw new Error("أحد المنتجات غير متوفر بالكمية المطلوبة");
      }

      const product = result.rows[0];

      total += Number(product.price) * qty;

      safeItems.push({
        productId: product.id,
        name: product.name,
        price: Number(product.price),
        quantity: qty,
        currency: product.currency
      });

      await client.query(
        "UPDATE products SET stock=stock-$1 WHERE id=$2",
        [qty, id]
      );
    }

    const currency = safeItems[0].currency;

    if (safeItems.some(item => item.currency !== currency)) {
      throw new Error("لا يمكن جمع عملات مختلفة في طلب واحد");
    }

    const order = await client.query(
      `INSERT INTO orders
       (user_id,customer_name,phone,address,country,
        payment_method,total,currency,items)
       VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)
       RETURNING id,order_status,payment_status,total,currency,created_at`,
      [
        req.user.sub,
        customerName,
        phone,
        address,
        country,
        paymentMethod,
        total,
        currency,
        JSON.stringify(safeItems)
      ]
    );

    await client.query("COMMIT");

    res.status(201).json({
      order: order.rows[0],
      message: "تم تسجيل الطلب بنجاح"
    });

  } catch (error) {
    await client.query("ROLLBACK");

    res.status(400).json({
      error: error.message
    });

  } finally {
    client.release();
  }
}));

// =================================
// طلبات المستخدم
// =================================

app.get("/api/orders/mine", auth, asyncRoute(async (req, res) => {
  const result = await pool.query(
    `SELECT id,total,currency,payment_method,payment_status,
            order_status,items,created_at
     FROM orders
     WHERE user_id=$1
     ORDER BY created_at DESC`,
    [req.user.sub]
  );

  res.json({ orders: result.rows });
}));

// =================================
// استقبال تحويلات AdGem
// =================================

app.post("/postbacks/adgem/v3", asyncRoute(async (req, res) => {
  const secret = process.env.ADGEM_POSTBACK_KEY;

  if (!secret) {
    return res.status(503).send("AdGem key not configured");
  }

  const received = String(req.get("Signature") || "");

  const expected = crypto
    .createHmac("sha256", secret)
    .update(req.rawBody || Buffer.from(""))
    .digest("hex");

  const a = Buffer.from(received, "utf8");
  const b = Buffer.from(expected, "utf8");

  if (
    a.length !== b.length ||
    !crypto.timingSafeEqual(a, b)
  ) {
    return res.status(401).send("Invalid signature");
  }

  const data = req.body?.data || {};

  if (
    !data.conversion_id ||
    !data.player_id ||
    !Number.isFinite(Number(data.amount))
  ) {
    return res.status(400).send("Invalid payload");
  }

  if (
    process.env.ADGEM_APP_ID &&
    String(data.app_id) !== String(process.env.ADGEM_APP_ID)
  ) {
    return res.status(400).send("Wrong app_id");
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const conversionId = String(data.conversion_id);
    const userId = Number(data.player_id);
    const amount = Math.floor(Number(data.amount));

    const existing = await client.query(
      "SELECT id FROM adgem_conversions WHERE conversion_id=$1",
      [conversionId]
    );

    if (existing.rowCount) {
      await client.query("COMMIT");
      return res.status(200).send("Duplicate ignored");
    }

    const user = await client.query(
      "SELECT id FROM users WHERE id=$1 FOR UPDATE",
      [userId]
    );

    if (!user.rowCount) {
      await client.query("ROLLBACK");
      return res.status(200).send("Unknown player ignored");
    }

    if (amount <= 0) {
      await client.query("ROLLBACK");
      return res.status(200).send("No reward");
    }

    await client.query(
      `INSERT INTO adgem_conversions
       (conversion_id,user_id,amount,payout,offer_name,payload)
       VALUES($1,$2,$3,$4,$5,$6)`,
      [
        conversionId,
        userId,
        amount,
        Number(data.payout || 0),
        String(data.offer_name || ""),
        JSON.stringify(req.body)
      ]
    );

    await client.query(
      "UPDATE users SET points=points+$1 WHERE id=$2",
      [amount, userId]
    );

    await client.query("COMMIT");

    res.status(200).send("Reward credited");

  } catch (error) {
    await client.query("ROLLBACK");
    throw error;

  } finally {
    client.release();
  }
}));

// =================================
// رابط عروض AdGem
// =================================

app.get("/api/adgem/wall", auth, (req, res) => {
  if (
    !process.env.ADGEM_WALL_URL ||
    !process.env.ADGEM_APP_ID
  ) {
    return res.status(503).json({
      error: "خدمة AdGem غير مهيأة حالياً"
    });
  }

  try {
    const url = new URL(process.env.ADGEM_WALL_URL);

    url.searchParams.set(
      "appid",
      process.env.ADGEM_APP_ID
    );

    url.searchParams.set(
      "playerid",
      String(req.user.sub)
    );

    res.json({ url: url.toString() });

  } catch {
    res.status(500).json({
      error: "رابط AdGem غير صحيح"
    });
  }
}));

// =================================
// لوحة الإدارة: الإحصائيات
// =================================

app.get("/api/admin/summary", admin, asyncRoute(async (req, res) => {
  const [users, products, orders, sales, points] = await Promise.all([
    pool.query(
      "SELECT COUNT(*)::int AS n FROM users WHERE role='customer'"
    ),
    pool.query(
      "SELECT COUNT(*)::int AS n FROM products WHERE active=TRUE"
    ),
    pool.query(
      "SELECT COUNT(*)::int AS n FROM orders"
    ),
    pool.query(
      "SELECT COALESCE(SUM(total),0) AS total FROM orders WHERE order_status<>'cancelled'"
    ),
    pool.query(
      "SELECT COALESCE(SUM(points),0) AS total FROM users"
    )
  ]);

  res.json({
    users: users.rows[0].n,
    products: products.rows[0].n,
    orders: orders.rows[0].n,
    sales: sales.rows[0].total,
    points: points.rows[0].total
  });
}));

// =================================
// جلب جميع المنتجات للمدير
// =================================

app.get("/api/admin/products", admin, asyncRoute(async (req, res) => {
  const result = await pool.query(
    `SELECT id,name,description,category,price,currency,
            image_url,stock,active,created_at
     FROM products
     ORDER BY created_at DESC`
  );

  res.json({
    products: result.rows
  });
}));

// =================================
// إضافة أو تعديل منتج
// =================================

app.post("/api/admin/products", admin, asyncRoute(async (req, res) => {
  const {
    id,
    name,
    description = "",
    category = "عام",
    price,
    currency = "DZD",
    image_url = "",
    stock = 0,
    active = true
  } = req.body || {};

  const productName = String(name || "").trim();
  const productPrice = Number(price);
  const productStock = Math.floor(Number(stock));

  if (
    !productName ||
    !Number.isFinite(productPrice) ||
    productPrice < 0 ||
    !Number.isInteger(productStock) ||
    productStock < 0
  ) {
    return res.status(400).json({
      error: "تحقق من اسم المنتج والسعر والمخزون"
    });
  }

  if (!["DZD", "USD", "EUR"].includes(currency)) {
    return res.status(400).json({
      error: "العملة غير صحيحة"
    });
  }

  let result;

  if (id) {
    result = await pool.query(
      `UPDATE products
       SET name=$1,description=$2,category=$3,price=$4,
           currency=$5,image_url=$6,stock=$7,active=$8
       WHERE id=$9
       RETURNING *`,
      [
        productName,
        description,
        category,
        productPrice,
        currency,
        image_url,
        productStock,
        Boolean(active),
        id
      ]
    );

    if (!result.rowCount) {
      return res.status(404).json({
        error: "المنتج غير موجود"
      });
    }

  } else {
    result = await pool.query(
      `INSERT INTO products
       (name,description,category,price,currency,image_url,stock,active)
       VALUES($1,$2,$3,$4,$5,$6,$7,$8)
       RETURNING *`,
      [
        productName,
        description,
        category,
        productPrice,
        currency,
        image_url,
        productStock,
        Boolean(active)
      ]
    );
  }

  res.json({
    product: result.rows[0],
    message: "تم حفظ المنتج"
  });
}));

// =================================
// إخفاء منتج دون حذف بياناته نهائياً
// =================================

app.delete("/api/admin/products/:id", admin, asyncRoute(async (req, res) => {
  const result = await pool.query(
    "UPDATE products SET active=FALSE WHERE id=$1 RETURNING id",
    [req.params.id]
  );

  if (!result.rowCount) {
    return res.status(404).json({
      error: "المنتج غير موجود"
    });
  }

  res.json({ ok: true });
}));

// =================================
// جميع الطلبات للمدير
// =================================

app.get("/api/admin/orders", admin, asyncRoute(async (req, res) => {
  const result = await pool.query(
    `SELECT id,user_id,customer_name,phone,address,country,
            payment_method,payment_status,order_status,
            total,currency,items,created_at
     FROM orders
     ORDER BY created_at DESC
     LIMIT 200`
  );

  res.json({ orders: result.rows });
}));

// =================================
// تحديث حالة الطلب
// =================================

app.patch("/api/admin/orders/:id", admin, asyncRoute(async (req, res) => {
  const allowed = [
    "new",
    "confirmed",
    "shipped",
    "delivered",
    "cancelled"
  ];

  const status = String(req.body.status || "");

  if (!allowed.includes(status)) {
    return res.status(400).json({
      error: "حالة الطلب غير صحيحة"
    });
  }

  const result = await pool.query(
    `UPDATE orders
     SET order_status=$1
     WHERE id=$2
     RETURNING id,order_status`,
    [status, req.params.id]
  );

  if (!result.rowCount) {
    return res.status(404).json({
      error: "الطلب غير موجود"
    });
  }

  res.json({
    order: result.rows[0],
    message: "تم تحديث حالة الطلب"
  });
}));

// =================================
// صفحة لوحة الإدارة
// =================================

app.get("/admin", (req, res) => {
  res.sendFile(
    path.join(__dirname, "public", "admin.html")
  );
});

// =================================
// معالجة الأخطاء
// =================================

app.use((err, req, res, next) => {
  console.error("Server error:", err);

  if (res.headersSent) {
    return next(err);
  }

  res.status(500).json({
    error: "حدث خطأ في الخادم"
  });
});

// =================================
// تشغيل التطبيق
// =================================

initDb()
  .then(() => {
    app.listen(PORT, "0.0.0.0", () => {
      console.log("BOR SHOP running on port " + PORT);
    });
  })
  .catch(error => {
    console.error("Startup failed:", error);
    process.exit(1);
  });
