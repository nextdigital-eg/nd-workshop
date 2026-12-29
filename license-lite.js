/* license-lite.js — قفل ترخيص مستقل لأي منتج من منتجاتنا.
   نفس مفتاح nd-apps ونفس صيغة التوكن: b64u(payload).b64u(sig) بتوقيع ECDSA P-256.
   payload: { p: كود المنتج, d: كود الجهاز, e: تاريخ الانتهاء (ثواني أو ملي ثانية) }
   بيشتغل أوفلاين بالكامل. الاستخدام:

     <script src="license-lite.js"></script>
     <script>
       Lic.init({ product: 'daftar', trialDays: 7 });
       if (Lic.locked()) { اعرض شاشة القفل بدل الاستخدام الحقيقي }
     </script>
*/
(function (global) {
  'use strict';

  var LIC_PUB = 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAExn-g-TYcv7sNEQna_y5RYfxXUHJ5LGN7QTAKkquV3fclwZlpyrqDJHRYcQiv8ssJFyY25JrL4agSPhrWnmSPYg';
  var WA = 'https://wa.me/201041665487';
  var K = {
    dev: 'lic.dev',
    seen: 'lic.seen',
    trialPrefix: 'lic.trial.',
    tokenPrefix: 'lic.token.',
    legacyTrial: 'lic.trial',
    legacyToken: 'lic.token',
  };

  /* مفاتيح منفصلة لكل منتج: منتجين على نفس الدومين ميسرقوش تجربة بعض ولا توكن بعض */
  var keys = { trial: 'lic.trial.', token: 'lic.token.' };

  function setProduct(p) {
    cfg.product = String(p || cfg.product);
    keys.trial = K.trialPrefix + cfg.product;
    keys.token = K.tokenPrefix + cfg.product;
  }

  function peekProduct(token) {
    try {
      var parts = String(token || '').split('.');
      if (parts.length !== 2) return '';
      var payload = JSON.parse(new TextDecoder().decode(b64uToBytes(parts[0])));
      return String(payload.p || payload.product || '');
    } catch (e) { return ''; }
  }

  /* ترحيل التوكن القديم لو كان بتاع نفس المنتج، عشان العملاء الحاليين ميتقفلوش */
  function migrate() {
    try {
      if (!read(keys.token)) {
        var legacy = read(K.legacyToken);
        if (legacy && peekProduct(legacy).toLowerCase() === String(cfg.product).toLowerCase()) {
          write(keys.token, legacy);
          localStorage.removeItem(K.legacyToken);
        }
      }
    } catch (e) {}
  }

  var cfg = { product: 'app', trialDays: 7, pub: LIC_PUB, mount: null, deviceId: null };

  function read(k) { try { return localStorage.getItem(k); } catch (e) { return null; } }
  function write(k, v) { try { localStorage.setItem(k, v); } catch (e) {} }

  function deviceId() {
    if (cfg.deviceId) {
      var given = typeof cfg.deviceId === 'function' ? cfg.deviceId() : cfg.deviceId;
      if (given) return String(given).toUpperCase();
    }
    var d = read(K.dev);
    if (d && /^(D-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}|[A-Z0-9-]{5,16})$/.test(d)) return d;
    var abc = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    var out = '';
    var buf = new Uint8Array(8);
    (global.crypto || global.msCrypto).getRandomValues(buf);
    for (var i = 0; i < 8; i++) out += abc[buf[i] % abc.length];
    write(K.dev, out);
    return out;
  }

  function b64uToBytes(s) {
    s = String(s).replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    var bin = atob(s);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  var keyPromise = null;
  function publicKey() {
    if (!keyPromise) {
      keyPromise = crypto.subtle.importKey('spki', b64uToBytes(cfg.pub), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    }
    return keyPromise;
  }

  /* فحص توكن: التوقيع + المنتج + الجهاز + الصلاحية */
  function verifyToken(token) {
    var raw = String(token || '').replace(/\s+/g, '');
    var parts = raw.split('.');
    if (parts.length !== 2) return Promise.resolve({ ok: false, err: 'صيغة الكود مش صح' });
    var payloadText;
    var payload;
    try {
      payloadText = new TextDecoder().decode(b64uToBytes(parts[0]));
      payload = JSON.parse(payloadText);
    } catch (e) {
      return Promise.resolve({ ok: false, err: 'مش قادرين نقرا الكود' });
    }
    return publicKey().then(function (key) {
      return crypto.subtle.verify(
        { name: 'ECDSA', hash: 'SHA-256' },
        key,
        b64uToBytes(parts[1]),
        new TextEncoder().encode(payloadText)
      );
    }).then(function (sigOk) {
      if (!sigOk) return { ok: false, err: 'الكود مش موقّع من عندنا' };
      var prod = payload.p || payload.product || payload.a || '';
      var dev = payload.d || payload.device || '';
      var expRaw = payload.e || payload.exp || payload.t || 0;
      if (prod && String(prod).toLowerCase() !== String(cfg.product).toLowerCase()) {
        return { ok: false, err: 'الكود ده بتاع منتج تاني' };
      }
      if (dev && String(dev).toUpperCase() !== deviceId()) {
        return { ok: false, err: 'الكود ده لجهاز تاني. كود جهازك ' + deviceId() };
      }
      if (!dev) return { ok: false, err: 'الكود مش مربوط بجهاز' };
      var expMs = 0;
      if (typeof expRaw === 'string' && /[^0-9]/.test(expRaw)) {
        expMs = Date.parse(expRaw);
        if (!isFinite(expMs)) expMs = 0;
      } else {
        var expNum = Number(expRaw);
        expMs = expNum > 1e12 ? expNum : expNum * 1000;
      }
      if (expMs && expMs < Date.now()) return { ok: false, err: 'الكود انتهت صلاحيته' };
      return { ok: true, payload: payload };
    }, function () { return { ok: false, err: 'حصلت مشكلة في فحص الكود' }; });
  }

  /* التجربة: أول فتح بيسجّل البداية، وأي رجوع في ساعة الجهاز بيعلّمها */
  function trial() {
    var t = null;
    try { t = JSON.parse(read(keys.trial) || 'null'); } catch (e) {}
    if (!t || !t.s) {
      t = { s: new Date().toISOString(), l: new Date().toISOString(), x: 0 };
      write(keys.trial, JSON.stringify(t));
      return t;
    }
    var now = Date.now();
    var last = Date.parse(t.l || t.s);
    if (isFinite(last) && now < last - 3600000) { t.x = 1; write(keys.trial, JSON.stringify(t)); }
    else if (!t.x && now > last) { t.l = new Date(now).toISOString(); write(keys.trial, JSON.stringify(t)); }
    return t;
  }

  function trialLeft() {
    var t = trial();
    if (t.x) return 0;
    var start = Date.parse(t.s);
    var used = (Date.now() - start) / 86400000;
    return Math.max(0, Math.ceil(cfg.trialDays - used));
  }

  var state = { activated: false, reason: '' };

  function check() {
    var token = read(keys.token);
    if (!token) { state.activated = false; state.reason = 'trial'; return Promise.resolve(state); }
    return verifyToken(token).then(function (r) {
      state.activated = !!r.ok;
      state.reason = r.ok ? 'active' : (r.err || 'bad');
      if (r.ok) write(K.seen, String(Date.now()));
      return state;
    });
  }

  function locked() {
    if (state.activated) return false;
    return trialLeft() <= 0;
  }

  function activate(code) {
    return verifyToken(code).then(function (r) {
      if (!r.ok) return r;
      write(keys.token, String(code).replace(/\s+/g, ''));
      state.activated = true;
      state.reason = 'active';
      return r;
    });
  }

  function lockHTML() {
    var dev = deviceId();
    return '' +
      '<div class="lic-lock" dir="rtl" style="position:fixed;inset:0;z-index:99999;display:flex;align-items:center;justify-content:center;background:#efe9dd;font-family:\'Noto Sans Arabic\',Tahoma,sans-serif;padding:20px">' +
      '<div style="max-width:420px;background:#fffdf8;border:1px solid #d9d2c5;border-radius:16px;padding:24px">' +
      '<h2 style="margin:0 0 8px;font-size:19px">التجربة خلصت</h2>' +
      '<p style="margin:0 0 14px;font-size:13.5px;line-height:1.9;color:#6b6459">الشاشات والبيانات كلها زي ما هي. عشان تكمّل استخدام حقيقي، ابعت كود الجهاز ده ونجهّزلك كود التفعيل.</p>' +
      '<div style="display:flex;gap:8px;align-items:center;margin-bottom:12px">' +
      '<code style="flex:1;background:#f7f4ec;border:1px solid #d9d2c5;border-radius:10px;padding:12px;text-align:center;font-size:20px;letter-spacing:2px" id="lic-dev">' + dev + '</code>' +
      '<button type="button" id="lic-copy" style="border:0;border-radius:10px;padding:12px 14px;background:#f1ece1;font:inherit;font-size:13px;cursor:pointer">انسخ</button>' +
      '</div>' +
      '<input id="lic-code" placeholder="الصق كود التفعيل هنا" style="width:100%;box-sizing:border-box;padding:12px;border:1px solid #d9d2c5;border-radius:10px;font:inherit;font-size:13px;margin-bottom:10px">' +
      '<button type="button" id="lic-go" style="width:100%;border:0;border-radius:10px;padding:13px;background:#0f6b52;color:#fff;font:inherit;font-size:14px;font-weight:700;cursor:pointer">فعّل</button>' +
      '<p id="lic-msg" style="min-height:20px;margin:10px 0 0;font-size:12.5px;color:#8a3b2e"></p>' +
      '<a href="' + WA + '" target="_blank" rel="noopener" style="display:block;text-align:center;margin-top:6px;font-size:12.5px;color:#0f6b52">كلّمنا على واتساب</a>' +
      '</div></div>';
  }

  function showLock() {
    var host = cfg.mount ? (typeof cfg.mount === 'string' ? document.querySelector(cfg.mount) : cfg.mount) : document.body;
    if (!host) return;
    var old = document.querySelector('.lic-lock');
    if (old) old.remove();
    host.insertAdjacentHTML('beforeend', lockHTML());
    var msg = document.getElementById('lic-msg');
    document.getElementById('lic-copy').onclick = function () {
      navigator.clipboard && navigator.clipboard.writeText(deviceId());
      msg.style.color = '#0f6b52'; msg.textContent = 'اتنسخ';
    };
    document.getElementById('lic-go').onclick = function () {
      var code = document.getElementById('lic-code').value;
      msg.style.color = '#8a3b2e';
      msg.textContent = 'بنفحص الكود…';
      activate(code).then(function (r) {
        if (r.ok) { location.reload(); return; }
        msg.textContent = r.err || 'الكود مش صح';
      });
    };
  }

  var Lic = {
    init: function (opts) {
      opts = opts || {};
      setProduct(opts.product || cfg.product);
      cfg.trialDays = opts.trialDays == null ? cfg.trialDays : opts.trialDays;
      cfg.pub = opts.pub || cfg.pub;
      cfg.mount = opts.mount || null;
      cfg.deviceId = opts.deviceId || null;
      migrate();
      deviceId();
      trial();
      return check().then(function (s) {
        if (locked()) showLock();
        return s;
      });
    },
    deviceId: deviceId,
    trialLeft: trialLeft,
    locked: locked,
    state: function () { return state; },
    activate: activate,
    verify: verifyToken,
    showLock: showLock,
    /* للاختبار بس */
    _cfg: cfg,
  };

  global.Lic = Lic;
})(typeof window !== 'undefined' ? window : globalThis);
