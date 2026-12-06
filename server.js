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
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL && process.env.DATABASE_URL.includes("localhost")
    ? false : (process.env.DATABASE_URL ? { rejectUnauthorized: false } : false)
});

app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors({ origin: true, credentials: true }));
// Keep raw body for AdGem HMAC-SHA256 signature verification.
app.use(express.json({
  limit: "1mb",
  verify: (req, res, buf) => { req.rawBody = Buffer.from(buf); }
}));
app.use(express.urlencoded({ extended: false }));
app.use(express.static(path.join(__dirname, "public")));

const asyncRoute = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const tokenFor = user => jwt.sign(
  { sub: String(user.id), role: user.role, email: user.email },
  process.env.JWT_SECRET,
  { expiresIn: "7d" }
);
function auth(req, res, next) {
  const token = (req.headers.authorization || "").replace(/^Bearer\s+/i, "") || req.cookies?.bor_token;
  if (!token) return res.status(401).json({ error: "يلزم تسجيل الدخول" });
  try { req.user = jwt.verify(token, process.env.JWT_SECRET); next(); }
  catch { return res.status(401).json({ error: "انتهت الجلسة، سجل الدخول مجدداً" }); }
}
const admin = (req, res, next) => auth(req, res, () =>
  req.user.role === "admin" ? next() : res.status(403).json({ error: "غير مصرح" })
);

async function initDb() {
  if (!process.env.DATABASE_URL) throw new Error("DATABASE_URL غير مضبوط. أضف قاعدة PostgreSQL.");
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY, name TEXT NOT NULL, email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'customer',
      points BIGINT NOT NULL DEFAULT 0, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS products (
      id BIGSERIAL PRIMARY KEY, name TEXT NOT NULL, description TEXT DEFAULT '',
      category TEXT DEFAULT 'عام', price NUMERIC(12,2) NOT NULL CHECK(price >= 0),
      currency TEXT NOT NULL DEFAULT 'DZD', image_url TEXT DEFAULT '',
      stock INTEGER NOT NULL DEFAULT 0, active BOOLEAN NOT NULL DEFAULT TRUE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS orders (
      id BIGSERIAL PRIMARY KEY, user_id BIGINT REFERENCES users(id),
      customer_name TEXT NOT NULL, phone TEXT NOT NULL, address TEXT NOT NULL,
      country TEXT NOT NULL DEFAULT 'DZ', payment_method TEXT NOT NULL,
      payment_status TEXT NOT NULL DEFAULT 'pending', order_status TEXT NOT NULL DEFAULT 'new',
      total NUMERIC(12,2) NOT NULL, currency TEXT NOT NULL DEFAULT 'DZD',
      items JSONB NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS adgem_conversions (
      id BIGSERIAL PRIMARY KEY, conversion_id TEXT UNIQUE NOT NULL,
      user_id BIGINT REFERENCES users(id), amount BIGINT NOT NULL,
      payout NUMERIC(12,4), offer_name TEXT, payload JSONB,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);
  if (process.env.ADMIN_EMAIL && process.env.ADMIN_PASSWORD) {
    const exists = await pool.query("SELECT id FROM users WHERE email=$1", [process.env.ADMIN_EMAIL.toLowerCase()]);
    if (!exists.rowCount) {
      const hash = await bcrypt.hash(process.env.ADMIN_PASSWORD, 12);
      await pool.query("INSERT INTO users(name,email,password_hash,role) VALUES($1,$2,$3,'admin')",
        ["BOR SHOP Admin", process.env.ADMIN_EMAIL.toLowerCase(), hash]);
      console.log("تم إنشاء حساب المدير من متغيرات البيئة.");
    }
  }
  const count = await pool.query("SELECT COUNT(*)::int AS n FROM products");
  if (count.rows[0].n === 0) {
    const demo = [
      ["سماعات لاسلكية","سماعات يومية بصوت واضح","إلكترونيات",4500,"DZD","https://images.unsplash.com/photo-1505740420928-5e560c06d30e?w=900",25],
      ["ساعة ذكية","ساعة لمتابعة النشاط والإشعارات","إلكترونيات",7800,"DZD","https://images.unsplash.com/photo-1523275335684-37898b6baf30?w=900",12],
      ["حقيبة عملية","حقيبة أنيقة للاستخدام اليومي","موضة",3200,"DZD","https://images.unsplash.com/photo-1553062407-98eeb64c6a62?w=900",18],
      ["مصباح مكتبي","إضاءة مريحة للمكتب والمنزل","المنزل",2100,"DZD","https://images.unsplash.com/photo-1507473885765-e6ed057f782c?w=900",30]
    ];
    for (const p of demo) {
      const img = p[5];
      await pool.query("INSERT INTO products(name,description,category,price,currency,image_url,stock) VALUES($1,$2,$3,$4,$5,$6,$7)",
        [p[0],p[1],p[2],p[3],p[4],img,p[6]]);
    }
  }
}

app.get("/api/health", (req,res) => res.json({ ok:true, app:"BOR SHOP", version:"1.0.0" }));
app.get("/api/config", (req,res) => res.json({
  storeName: "BOR SHOP",
  adgemEnabled: Boolean(process.env.ADGEM_APP_ID && process.env.ADGEM_WALL_URL),
  adgemAppId: process.env.ADGEM_APP_ID || "",
  electronicPaymentEnabled: Boolean(process.env.PAYMENT_PROVIDER_URL),
  currencies: ["DZD","USD","EUR"]
}));

app.post("/api/auth/register", asyncRoute(async (req,res) => {
  const { name,email,password } = req.body || {};
  if (!name || !email || !password || String(password).length < 8)
    return res.status(400).json({error:"أدخل الاسم والبريد وكلمة مرور من 8 أحرف على الأقل"});
  const hash = await bcrypt.hash(String(password),12);
  try {
    const q = await pool.query(
      "INSERT INTO users(name,email,password_hash) VALUES($1,$2,$3) RETURNING id,name,email,role,points",
      [String(name).trim(),String(email).trim().toLowerCase(),hash]);
    const u=q.rows[0]; res.status(201).json({token:tokenFor(u),user:u});
  } catch(e) { if(e.code==="23505") return res.status(409).json({error:"البريد مسجل مسبقاً"}); throw e; }
}));
app.post("/api/auth/login", asyncRoute(async(req,res)=>{
  const {email,password}=req.body||{};
  const q=await pool.query("SELECT * FROM users WHERE email=$1",[String(email||"").toLowerCase()]);
  if(!q.rowCount || !(await bcrypt.compare(String(password||""),q.rows[0].password_hash)))
    return res.status(401).json({error:"البريد أو كلمة المرور غير صحيحة"});
  const u=q.rows[0]; res.json({token:tokenFor(u),user:{id:u.id,name:u.name,email:u.email,role:u.role,points:u.points}});
}));
app.get("/api/me",auth,asyncRoute(async(req,res)=>{
  const q=await pool.query("SELECT id,name,email,role,points FROM users WHERE id=$1",[req.user.sub]);
  if(!q.rowCount) return res.status(404).json({error:"المستخدم غير موجود"});
  res.json({user:q.rows[0]});
}));

app.get("/api/products",asyncRoute(async(req,res)=>{
  const {q,category}=req.query;
  const args=[]; let where="active=TRUE";
  if(q){args.push("%"+String(q).slice(0,80)+"%");where+=" AND (name ILIKE $"+args.length+" OR description ILIKE $"+args.length+")";}
  if(category && category!=="الكل"){args.push(category);where+=" AND category=$"+args.length;}
  const rows=await pool.query(`SELECT id,name,description,category,price,currency,image_url,stock FROM products WHERE ${where} ORDER BY created_at DESC`,args);
  res.json({products:rows.rows});
}));
app.get("/api/categories",asyncRoute(async(req,res)=>{
  const q=await pool.query("SELECT DISTINCT category FROM products WHERE active=TRUE ORDER BY category");
  res.json({categories:["الكل",...q.rows.map(x=>x.category)]});
}));
app.post("/api/orders",auth,asyncRoute(async(req,res)=>{
  const {items,customerName,phone,address,country="DZ",paymentMethod="cod"}=req.body||{};
  if(!Array.isArray(items)||!items.length||!customerName||!phone||!address)
    return res.status(400).json({error:"أكمل بيانات التوصيل والسلة"});
  if(!["cod","online"].includes(paymentMethod)) return res.status(400).json({error:"طريقة الدفع غير صحيحة"});
  if(paymentMethod==="online")
    return res.status(503).json({error:"الدفع الإلكتروني غير مفعّل في هذه النسخة. يجب ربط بوابة دفع حقيقية والتحقق من إشعاراتها قبل استقبال المدفوعات."});
  const client=await pool.connect();
  try {
    await client.query("BEGIN");
    let total=0; const safeItems=[];
    for(const item of items){
      const id=Number(item.productId), qty=Math.max(1,Math.min(20,Number(item.quantity)||1));
      const p=await client.query("SELECT id,name,price,currency,stock FROM products WHERE id=$1 AND active=TRUE FOR UPDATE",[id]);
      if(!p.rowCount || p.rows[0].stock<qty) throw new Error("أحد المنتجات غير متوفر بالكمية المطلوبة");
      const product=p.rows[0]; total+=Number(product.price)*qty;
      safeItems.push({productId:product.id,name:product.name,price:Number(product.price),quantity:qty,currency:product.currency});
      await client.query("UPDATE products SET stock=stock-$1 WHERE id=$2",[qty,id]);
    }
    const currency=safeItems[0].currency;
    if(safeItems.some(x=>x.currency!==currency)) throw new Error("لا يمكن جمع عملات مختلفة في طلب واحد");
    const order=await client.query(
      `INSERT INTO orders(user_id,customer_name,phone,address,country,payment_method,total,currency,items)
       VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id,order_status,payment_status,total,currency,created_at`,
      [req.user.sub,customerName,phone,address,country,paymentMethod,total,currency,JSON.stringify(safeItems)]);
    await client.query("COMMIT");
    res.status(201).json({order:order.rows[0],message:"تم تسجيل الطلب"});
  } catch(e){await client.query("ROLLBACK");res.status(400).json({error:e.message});}
  finally{client.release();}
}));
app.get("/api/orders/mine",auth,asyncRoute(async(req,res)=>{
  const q=await pool.query("SELECT id,total,currency,payment_method,payment_status,order_status,items,created_at FROM orders WHERE user_id=$1 ORDER BY created_at DESC",[req.user.sub]);
  res.json({orders:q.rows});
}));

// AdGem v3: POST + HMAC-SHA256 over the exact raw JSON body.
// Configure this URL in AdGem: https://YOUR-DOMAIN/postbacks/adgem/v3
app.post("/postbacks/adgem/v3",asyncRoute(async(req,res)=>{
  const secret=process.env.ADGEM_POSTBACK_KEY;
  if(!secret) return res.status(503).send("AdGem postback key is not configured");
  const received=String(req.get("Signature")||"");
  const expected=crypto.createHmac("sha256",secret).update(req.rawBody||Buffer.from("")).digest("hex");
  const a=Buffer.from(received,"utf8"), b=Buffer.from(expected,"utf8");
  if(a.length!==b.length || !crypto.timingSafeEqual(a,b)) return res.status(401).send("Invalid signature");
  const data=req.body?.data||{};
  if(!data.conversion_id || !data.player_id || !Number.isFinite(Number(data.amount)))
    return res.status(400).send("Invalid payload");
  if(process.env.ADGEM_APP_ID && String(data.app_id)!==String(process.env.ADGEM_APP_ID))
    return res.status(400).send("Wrong app_id");
  const client=await pool.connect();
  try {
    await client.query("BEGIN");
    const existing=await client.query("SELECT id FROM adgem_conversions WHERE conversion_id=$1",[String(data.conversion_id)]);
    if(existing.rowCount){await client.query("COMMIT");return res.status(200).send("Duplicate ignored");}
    const uid=Number(data.player_id);
    const user=await client.query("SELECT id FROM users WHERE id=$1 FOR UPDATE",[uid]);
    if(!user.rowCount){await client.query("ROLLBACK");return res.status(200).send("Unknown player ignored");}
    const amount=Math.max(0,Math.floor(Number(data.amount)));
    if(amount===0){await client.query("COMMIT");return res.status(200).send("No reward");}
    await client.query("INSERT INTO adgem_conversions(conversion_id,user_id,amount,payout,offer_name,payload) VALUES($1,$2,$3,$4,$5,$6)",
      [String(data.conversion_id),uid,amount,Number(data.payout||0),String(data.offer_name||""),JSON.stringify(req.body)]);
    await client.query("UPDATE users SET points=points+$1 WHERE id=$2",[amount,uid]);
    await client.query("COMMIT");
    res.status(200).send("Reward credited");
  }catch(e){await client.query("ROLLBACK");throw e;}finally{client.release();}
}));

app.get("/api/adgem/wall",auth,(req,res)=>{
  if(!process.env.ADGEM_WALL_URL || !process.env.ADGEM_APP_ID)
    return res.status(503).json({error:"أدخل رابط Offerwall ومعرّف التطبيق بعد موافقة AdGem"});
  const url=new URL(process.env.ADGEM_WALL_URL);
  url.searchParams.set("appid",process.env.ADGEM_APP_ID);
  url.searchParams.set("playerid",String(req.user.sub));
  res.json({url:url.toString()});
});

// Admin endpoints
app.get("/api/admin/summary",admin,asyncRoute(async(req,res)=>{
  const [u,p,o,r]=await Promise.all([
    pool.query("SELECT COUNT(*)::int n FROM users WHERE role='customer'"),
    pool.query("SELECT COUNT(*)::int n FROM products"),
    pool.query("SELECT COUNT(*)::int n FROM orders"),
    pool.query("SELECT COALESCE(SUM(total),0) total FROM orders")
  ]);
  res.json({users:u.rows[0].n,products:p.rows[0].n,orders:o.rows[0].n,sales:r.rows[0].total});
}));
app.post("/api/admin/products",admin,asyncRoute(async(req,res)=>{
  const {id,name,description="",category="عام",price,currency="DZD",image_url="",stock=0,active=true}=req.body||{};
  if(!name || !Number.isFinite(Number(price)) || Number(price)<0) return res.status(400).json({error:"اسم المنتج والسعر مطلوبان"});
  let q;
  if(id) q=await pool.query(`UPDATE products SET name=$1,description=$2,category=$3,price=$4,currency=$5,image_url=$6,stock=$7,active=$8 WHERE id=$9 RETURNING *`,
    [name,description,category,price,currency,image_url,stock,active,id]);
  else q=await pool.query(`INSERT INTO products(name,description,category,price,currency,image_url,stock,active) VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING *`,
    [name,description,category,price,currency,image_url,stock,active]);
  res.json({product:q.rows[0]});
}));
app.delete("/api/admin/products/:id",admin,asyncRoute(async(req,res)=>{
  await pool.query("UPDATE products SET active=FALSE WHERE id=$1",[req.params.id]);res.json({ok:true});
}));
app.get("/api/admin/orders",admin,asyncRoute(async(req,res)=>{
  const q=await pool.query("SELECT id,customer_name,phone,address,country,payment_method,payment_status,order_status,total,currency,items,created_at FROM orders ORDER BY created_at DESC LIMIT 200");
  res.json({orders:q.rows});
}));
app.patch("/api/admin/orders/:id",admin,asyncRoute(async(req,res)=>{
  const allowed=["new","confirmed","shipped","delivered","cancelled"];
  if(!allowed.includes(req.body.status)) return res.status(400).json({error:"حالة غير صحيحة"});
  const q=await pool.query("UPDATE orders SET order_status=$1 WHERE id=$2 RETURNING id,order_status",[req.body.status,req.params.id]);
  res.json({order:q.rows[0]});
}));

app.get("/admin", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

app.get("*", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});
app.use((err,req,res,next)=>{console.error(err);res.status(500).json({error:"حدث خطأ في الخادم"});});

initDb().then(()=>app.listen(PORT,()=>console.log(`BOR SHOP running on ${PORT}`)))
  .catch(err=>{console.error("Startup failed:",err);process.exit(1);});

// ==============================
// فحص الخدمة والإعدادات
// ==============================

app.get("/api/health", (req, res) => {
  res.json({ ok: true, service: "BOR SHOP" });
});

app.get("/api/config", (req, res) => {
  res.json({
    storeName: "BOR SHOP",
    currency: "DZD",
    adgemEnabled: Boolean(
      process.env.ADGEM_APP_ID && process.env.ADGEM_WALL_URL
    )
  });
});

// ==============================
// إنشاء حساب جديد
// ==============================

app.post("/api/auth/register", asyncRoute(async (req, res) => {
  const name = String(req.body.name || "").trim();
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");

  if (!name || !email || password.length < 8) {
    return res.status(400).json({
      error: "أدخل الاسم والبريد وكلمة مرور من 8 أحرف على الأقل"
    });
  }

  const existing = await pool.query(
    "SELECT id FROM users WHERE lower(email)=$1",
    [email]
  );

  if (existing.rowCount) {
    return res.status(409).json({
      error: "هذا البريد مسجل من قبل"
    });
  }

  const hash = await bcrypt.hash(password, 12);

  const result = await pool.query(
    `INSERT INTO users(name,email,password_hash,role)
     VALUES($1,$2,$3,'customer')
     RETURNING id,name,email,role,points`,
    [name, email, hash]
  );

  const user = result.rows[0];

  res.status(201).json({
    message: "تم إنشاء الحساب بنجاح",
    token: tokenFor(user),
    user
  });
}));

// ==============================
// تسجيل الدخول
// ==============================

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
      error: "البريد الإلكتروني أو كلمة المرور غير صحيحة"
    });
  }

  const user = result.rows[0];
  const valid = await bcrypt.compare(password, user.password_hash);

  if (!valid) {
    return res.status(401).json({
      error: "البريد الإلكتروني أو كلمة المرور غير صحيحة"
    });
  }

  delete user.password_hash;

  res.json({
    message: "تم تسجيل الدخول",
    token: tokenFor(user),
    user
  });
}));

// ==============================
// معلومات المستخدم الحالي
// ==============================

app.get("/api/me", auth, asyncRoute(async (req, res) => {
  const result = await pool.query(
    `SELECT id,name,email,role,points
     FROM users WHERE id=$1`,
    [req.user.sub]
  );

  if (!result.rowCount) {
    return res.status(404).json({
      error: "الحساب غير موجود"
    });
  }

  res.json({ user: result.rows[0] });
}));

// ==============================
// عرض المنتجات
// ==============================

app.get("/api/products", asyncRoute(async (req, res) => {
  const category = String(req.query.category || "").trim();
  const search = String(req.query.search || "").trim();

  const result = await pool.query(
    `SELECT id,name,description,category,price,currency,
            image_url,stock
     FROM products
     WHERE active=TRUE
       AND ($1='' OR category=$1)
       AND ($2='' OR name ILIKE '%' || $2 || '%'
                    OR description ILIKE '%' || $2 || '%')
     ORDER BY created_at DESC`,
    [category, search]
  );

  res.json({ products: result.rows });
}));

// ==============================
// التصنيفات
// ==============================

app.get("/api/categories", asyncRoute(async (req, res) => {
  const result = await pool.query(
    `SELECT DISTINCT category
     FROM products
     WHERE active=TRUE
       AND category IS NOT NULL
       AND category<>''
     ORDER BY category`
  );

  res.json({
    categories: ["الكل", ...result.rows.map(row => row.category)]
  });
}));

// ==============================
// إنشاء طلب جديد
// ==============================

app.post("/api/orders", auth, asyncRoute(async (req, res) => {
  const customerName = String(req.body.customer_name || req.body.name || "").trim();
  const phone = String(req.body.phone || "").trim();
  const address = String(req.body.address || "").trim();
  const paymentMethod = String(req.body.payment_method || "cod").trim();
  const items = Array.isArray(req.body.items) ? req.body.items : [];

  if (!customerName || !phone || !address || !items.length) {
    return res.status(400).json({
      error: "يرجى إدخال الاسم والهاتف والعنوان واختيار المنتجات"
    });
  }

  if (paymentMethod !== "cod") {
    return res.status(400).json({
      error: "الدفع الإلكتروني غير متاح حالياً. اختر الدفع عند الاستلام"
    });
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    let total = 0;
    const finalItems = [];

    for (const item of items) {
      const productId = Number(item.product_id || item.id);
      const quantity = Math.floor(Number(item.quantity || item.qty || 0));

      if (!Number.isInteger(productId) || productId <= 0 ||
          !Number.isInteger(quantity) || quantity <= 0 || quantity > 100) {
        throw new Error("بيانات أحد المنتجات غير صحيحة");
      }

      const productResult = await client.query(
        `SELECT id,name,price,currency,stock
         FROM products
         WHERE id=$1 AND active=TRUE
         FOR UPDATE`,
        [productId]
      );

      if (!productResult.rowCount) {
        throw new Error("أحد المنتجات لم يعد متاحاً");
      }

      const product = productResult.rows[0];

      if (product.stock < quantity) {
        throw new Error("الكمية المطلوبة غير متوفرة للمنتج: " + product.name);
      }

      const unitPrice = Number(product.price);
      const lineTotal = unitPrice * quantity;
      total += lineTotal;

      finalItems.push({
        product_id: product.id,
        name: product.name,
        price: unitPrice,
        quantity,
        currency: product.currency,
        subtotal: lineTotal
      });

      await client.query(
        "UPDATE products SET stock=stock-$1 WHERE id=$2",
        [quantity, product.id]
      );
    }

    const orderResult = await client.query(
      `INSERT INTO orders
       (user_id,customer_name,phone,address,country,
        payment_method,payment_status,order_status,total,currency,items)
       VALUES($1,$2,$3,$4,$5,$6,'pending','new',$7,'DZD',$8)
       RETURNING *`,
      [
        req.user.sub,
        customerName,
        phone,
        address,
        String(req.body.country || "DZ"),
        paymentMethod,
        total,
        JSON.stringify(finalItems)
      ]
    );

    await client.query("COMMIT");

    res.status(201).json({
      message: "تم استلام طلبك بنجاح",
      order: orderResult.rows[0]
    });

  } catch (error) {
    await client.query("ROLLBACK");

    res.status(400).json({
      error: error.message || "تعذر إنشاء الطلب"
    });

  } finally {
    client.release();
  }
}));

// ==============================
// طلبات المستخدم
// ==============================

app.get("/api/orders/mine", auth, asyncRoute(async (req, res) => {
  const result = await pool.query(
    `SELECT id,customer_name,phone,address,payment_method,
            payment_status,order_status,total,currency,items,created_at
     FROM orders
     WHERE user_id=$1
     ORDER BY created_at DESC`,
    [req.user.sub]
  );

  res.json({ orders: result.rows });
}));

