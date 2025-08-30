const path = require('path');
const fs = require('fs');
const express = require('express');
const helmet = require('helmet');
const compression = require('compression');
const multer = require('multer');
const { v4: uuidv4 } = require('uuid');
const sanitizeHtml = require('sanitize-html');
const cookieParser = require('cookie-parser');
const rateLimit = require('express-rate-limit');
const hpp = require('hpp');
const { load, save, nextId } = require('./src/db');

const app = express();
const PORT = process.env.PORT || 3000;
const SITE_NAME = process.env.SITE_NAME || 'OkazGo';
const UPLOAD_DIR = path.join(__dirname, 'uploads');
if (!fs.existsSync(UPLOAD_DIR)) fs.mkdirSync(UPLOAD_DIR, { recursive: true });

// Helmet / CSP
app.use(helmet({
  contentSecurityPolicy: {
    useDefaults: true,
    directives: {
      "default-src": ["'self'"],
      "img-src": ["'self'", "data:"],
      "script-src": ["'self'"],
      "style-src": ["'self'"],
      "object-src": ["'none'"],
      "frame-ancestors": ["'none'"]
    }
  },
  referrerPolicy: { policy: "strict-origin-when-cross-origin" }
}));
app.use(compression());
app.use(hpp());
app.disable('x-powered-by');

// Parsers
app.use(express.urlencoded({ extended: false, limit: '2mb' }));
app.use(express.json({ limit: '2mb' }));
app.use(cookieParser());

// Static
app.use('/public', express.static(path.join(__dirname, 'public'), { maxAge: '7d', immutable: true }));
app.use('/uploads', express.static(UPLOAD_DIR, { maxAge: '30d' }));

// Views
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

// CSRF maison (double cookie + champ caché)
function issueCsrf(req, res, next) {
  let token = req.cookies['okz_csrf'];
  if (!token) {
    token = uuidv4().replace(/-/g,'');
    res.cookie('okz_csrf', token, { sameSite: 'strict', httpOnly: false, secure: false, path: '/' });
  }
  res.locals.csrfToken = token;
  next();
}
function requireCsrf(req, res, next) {
  const cookieTok = req.cookies['okz_csrf'];
  const formTok = req.body._csrf || req.headers['x-csrf-token'];
  if (!cookieTok || !formTok || cookieTok !== formTok) return res.status(403).send('CSRF token invalide.');
  next();
}

// Rate limits
const globalLimiter = rateLimit({ windowMs: 60*1000, max: 120, standardHeaders: true, legacyHeaders: false });
const writeLimiter = rateLimit({ windowMs: 60*1000, max: 12, standardHeaders: true, legacyHeaders: false });
app.use(globalLimiter);

// Uploads (JPEG/PNG/WEBP) + vérification signature
const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, UPLOAD_DIR),
  filename: (req, file, cb) => cb(null, uuidv4() + (path.extname(file.originalname)||'').toLowerCase())
});
function fileFilter(req, file, cb) {
  const allowed = ['image/jpeg','image/png','image/webp'];
  if (!allowed.includes(file.mimetype)) return cb(new Error('Format non autorisé'));
  cb(null, true);
}
const upload = multer({ storage, fileFilter, limits: { fileSize: 6*1024*1024, files: 8 } });

function looksLikeImage(fp) {
  try {
    const fd = fs.openSync(fp, 'r'); const buf = Buffer.alloc(12); fs.readSync(fd, buf, 0, 12, 0); fs.closeSync(fd);
    const isJPEG = buf[0]===0xFF && buf[1]===0xD8 && buf[2]===0xFF;
    const isPNG  = buf[0]===0x89 && buf[1]===0x50 && buf[2]===0x4E && buf[3]===0x47;
    const isRIFF = buf.toString('ascii',0,4)==='RIFF' && buf.toString('ascii',8,12)==='WEBP';
    return isJPEG || isPNG || isRIFF;
  } catch { return false; }
}

const CATEGORIES = ['auto','moto','immo','tech','autres'];
const s = (str) => sanitizeHtml(str||'', { allowedTags: [], allowedAttributes: {} }).trim();

// Seed
(function seed(){
  const data = load();
  if (!data.listings || !data.listings.length) {
    const now = new Date().toISOString();
    data.listings = [{
      id: 1, category: 'auto', title: 'Peugeot 208 1.2 PureTech', description: 'Bon état, CT OK',
      price: 9500, city: 'Lyon', email: 'exemple@domaine.fr', phone: '0600000000',
      edit_token: 'seed-token', cover: '/public/img/demo.jpg', images: [], created_at: now
    }];
    save(data);
  }
})();

// Routes
app.get('/', issueCsrf, (req, res) => {
  const data = load();
  const q = s(req.query.q);
  const cat = CATEGORIES.includes(req.query.category) ? req.query.category : '';
  let items = (data.listings||[]).filter(l => !l.deleted);
  if (cat) items = items.filter(l => l.category === cat);
  if (q) items = items.filter(l =>
    (l.title||'').toLowerCase().includes(q.toLowerCase()) ||
    (l.city||'').toLowerCase().includes(q.toLowerCase())
  );
  items.sort((a,b)=> new Date(b.created_at)-new Date(a.created_at));
  res.render('index', { siteName: SITE_NAME, listings: items, totalCount: items.length, page:1, pageSize: items.length, query: req.query, categories: CATEGORIES, csrfToken: res.locals.csrfToken });
});

app.get('/listing/new', issueCsrf, (req, res) => {
  res.render('new', { siteName: SITE_NAME, categories: CATEGORIES, csrfToken: res.locals.csrfToken });
});

app.post('/listing', writeLimiter, upload.array('images', 8), issueCsrf, requireCsrf, (req, res) => {
  if (req.body.website) return res.status(400).send('Requête rejetée.');
  const images = (req.files||[]).map(f => {
    if (!looksLikeImage(f.path)) { try { fs.unlinkSync(f.path); } catch {} ; return null; }
    return '/uploads/' + path.basename(f.path);
  }).filter(Boolean);

  const data = load();
  const id = nextId(data.listings || []);
  const now = new Date().toISOString();
  const editToken = uuidv4();
  const listing = {
    id,
    category: CATEGORIES.includes(req.body.category) ? req.body.category : 'autres',
    title: s(req.body.title).slice(0,120),
    description: s(req.body.description).slice(0,5000),
    price: parseInt(req.body.price||'0',10) || 0,
    city: s(req.body.city).slice(0,80),
    email: s(req.body.email||'').slice(0,120),
    phone: s(req.body.phone||'').slice(0,40),
    edit_token: editToken,
    cover: images[0] || '/public/img/demo.jpg',
    images,
    created_at: now
  };
  data.listings = data.listings || [];
  data.listings.push(listing);
  save(data);
  res.render('created', { siteName: SITE_NAME, editToken, listingId: id });
});

app.get('/l/:id', issueCsrf, (req, res) => {
  const data = load();
  const id = parseInt(req.params.id,10);
  const listing = (data.listings||[]).find(l => l.id === id && !l.deleted);
  if (!listing) return res.status(404).send('Annonce introuvable');
  res.render('show', { siteName: SITE_NAME, listing, csrfToken: res.locals.csrfToken, sent: req.query.sent });
});

app.post('/l/:id/message', writeLimiter, issueCsrf, requireCsrf, (req, res) => {
  const id = parseInt(req.params.id,10);
  const data = load();
  const listing = (data.listings||[]).find(l => l.id === id && !l.deleted);
  if (!listing) return res.status(404).send('Annonce introuvable');
  res.redirect('/l/' + id + '?sent=1');
});

app.get('/manage/:token', issueCsrf, (req, res) => {
  const data = load();
  const listing = (data.listings||[]).find(l => l.edit_token === req.params.token && !l.deleted);
  if (!listing) return res.status(404).send('Lien invalide');
  res.render('manage', { siteName: SITE_NAME, listing, csrfToken: res.locals.csrfToken });
});

app.post('/manage/:token/sold', writeLimiter, issueCsrf, requireCsrf, (req, res) => {
  const data = load();
  const idx = (data.listings||[]).findIndex(l => l.edit_token === req.params.token && !l.deleted);
  if (idx === -1) return res.status(404).send('Lien invalide');
  data.listings[idx].sold = true; save(data);
  res.redirect('/manage/' + req.params.token + '?ok=1');
});

app.post('/manage/:token/delete', writeLimiter, issueCsrf, requireCsrf, (req, res) => {
  const data = load();
  const idx = (data.listings||[]).findIndex(l => l.edit_token === req.params.token && !l.deleted);
  if (idx === -1) return res.status(404).send('Lien invalide');
  data.listings[idx].deleted = true; save(data);
  res.redirect('/manage/' + req.params.token + '?deleted=1');
});

app.use((req,res)=> res.status(404).render('404', { siteName: SITE_NAME }));

app.listen(PORT, () => console.log(`OkazGo prêt sur http://localhost:${PORT}`));
