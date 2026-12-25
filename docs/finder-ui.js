/* No-Bootloader Root Toolkit — שכבת UI למנוע ההתאמה (DOM בלבד, ללא תלות חיצונית).
   תלוי ב-window.FINDER_DATA (finder-data.js) וב-window.FINDER_ENGINE (finder-engine.js). */
(function () {
  'use strict';

  var DATA = window.FINDER_DATA, E = window.FINDER_ENGINE;
  if (!DATA || !E) return;

  var STATUS = DATA.STATUS, FAMILY = DATA.FAMILY, CHANNEL = DATA.CHANNEL;
  var MFR_LABEL = DATA.MFR_LABEL, CHIPSET_LABEL = DATA.CHIPSET_LABEL;
  var CAT_LABEL = { kernel: 'אקספלויט קרנל', chipset: "צ'יפסט / דרייבר יצרן" };

  function $(id) { return document.getElementById(id); }

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function chip(text, cls) {
    return '<span class="chip' + (cls ? ' ' + cls : '') + '">' + esc(text) + '</span>';
  }
  function safeUrl(u) {
    u = String(u || '');
    return /^https?:\/\//i.test(u) ? u : '';
  }
  function extLink(url, label) {
    return '<a href="' + esc(url) + '" target="_blank" rel="noopener">' + esc(label) + ' ↗</a>';
  }

  function channelMeta(meta) {
    return CHANNEL[(meta && meta.channel) || 'none'] || CHANNEL.none;
  }
  function channelChip(meta) {
    var ch = channelMeta(meta);
    return chip('ערוץ: ' + ch.label, ch.chip);
  }
  function filterByChannel(ev) {
    if (!ev.device.channel) return ev;
    function keep(item) { return ((item.meta && item.meta.channel) || 'none') === ev.device.channel; }
    return {
      device: ev.device,
      exploits: ev.exploits.filter(keep),
      ports: ev.ports.filter(keep),
      research: ev.research.filter(keep),
      history: ev.history,
      hasAnyInput: ev.hasAnyInput
    };
  }

  var MODELS = [
    'Galaxy A17 (SM-A175F)', 'Galaxy S23', 'Galaxy S25 Ultra', 'Galaxy S26 Ultra', 'Galaxy Z Fold8',
    'Pixel 9', 'Pixel 10', 'Chromecast HD (sabrina)',
    'Xiaomi 17', 'Xiaomi 17 Pro Max', 'Xiaomi 18 Pro', 'Xiaomi 15', 'Redmi K70', 'Redmi K90 Max', 'MiTV4',
    'OnePlus 16 (PYB110)', 'OnePlus 15T (PLZ110)', 'OnePlus 13', 'OnePlus Ace 6', 'OnePlus Pad 3 (OPD2415)',
    'OPPO Find X8s (PKT110)', 'OPPO PKB110',
    'realme RMX5010', 'realme RMX6699', 'vivo X200 Ultra (V2454A)', 'vivo X200 (PD2415)',
    'iQOO 15', 'iQOO Z9 Turbo (V2352A)', 'iQOO Neo8', 'iQOO Neo7 竞速版',
    'Honor 90 (REA-AN00)', 'Honor MagicPad3 Pro (YLP-W00)', 'Nothing Phone 2 (A065)',
    'Lenovo Legion Y700 (TB320FC)', 'Lenovo Tab Pro GT (TB710FU)',
    'Meta Quest 3', 'Meta Quest 3S', 'Amazon Fire TV 4K Max', 'T-Mobile REVVL 7 Pro 5G'
  ];

  var el = {};

  /* ============================================================
     סיכום
     ============================================================ */
  function summaryHtml(ev) {
    var d = ev.device, facts = [];
    var inferred = '';
    if (d.manufacturer) {
      facts.push(chip('יצרן: ' + (MFR_LABEL[d.manufacturer] || d.manufacturer), 'info'));
    } else {
      inferred = E.inferManufacturer(d.model);
      if (inferred) facts.push(chip('יצרן (זוהה מהדגם): ' + (MFR_LABEL[inferred] || inferred), 'info'));
    }
    if (d.model) facts.push(chip('דגם: ' + d.model));
    if (d.android != null) facts.push(chip('Android ' + d.android));
    if (d.kernel) {
      facts.push(chip('קרנל ' + d.kernel.ver + ' · ענף ' + d.kernel.branch + (d.kernel.rc ? ' · rc' + d.kernel.rc : ''), 'info'));
      var kmi = DATA.KMI_HINT[d.kernel.branch];
      if (d.kernel.androidHint) facts.push(chip('KMI לפי הקרנל: android' + d.kernel.androidHint + '-' + d.kernel.branch));
      else if (kmi) facts.push(chip('KMI מתאים: ' + kmi));
    } else if (d.kernelRaw) {
      facts.push(chip('קרנל: לא זוהתה גרסה מתוך "' + d.kernelRaw + '"', 'warn'));
    }
    if (d.chipset) facts.push(chip("צ'יפסט: " + (CHIPSET_LABEL[d.chipset] || d.chipset)));
    if (d.spl) facts.push(chip('SPL: ' + d.spl.raw, 'info'));
    if (d.shizuku) facts.push(chip('Shizuku ✓', 'ok'));
    if (d.channel && CHANNEL[d.channel]) {
      facts.push(chip('ערוץ מסונן: ' + CHANNEL[d.channel].label, 'info'));
    }

    var counts = { likely: 0, check: 0, patched: 0, unknown: 0, pending: 0, info: 0 };
    ev.exploits.forEach(function (x) {
      if (x.pendingKernel) counts.pending++;
      else if (counts[x.status] != null) counts[x.status]++;
    });
    var statusChips = [];
    if (counts.likely) statusChips.push(chip('כנראה פגיע: ' + counts.likely, 'ok'));
    if (counts.check) statusChips.push(chip('דורש בדיקה: ' + counts.check, 'warn'));
    if (counts.pending) statusChips.push(chip('ממתין לקרנל: ' + counts.pending, 'info'));
    if (counts.unknown) statusChips.push(chip('לא ידוע: ' + counts.unknown, 'info'));
    if (counts.patched) statusChips.push(chip('תוקן: ' + counts.patched, 'bad'));
    if (counts.info) statusChips.push(chip('מידע: ' + counts.info, 'info'));

    var sentence;
    if (!d.kernel && d.kernelRaw) {
      sentence = 'לא ניתן לזהות גרסת קרנל מתוך הטקסט שהוזן. הזן משהו בפורמט <code>6.12.69</code> או הדבק את הפלט המלא של <code>uname -r</code> — עד אז בדיקת הפגיעוּת ממתינה.';
    } else if (!d.kernel) {
      sentence = 'לא הוזנה גרסת קרנל — בדיקת הפגיעוּת ממתינה. <strong>הזן את הפלט של <code>uname -r</code></strong> (או לפחות <code>major.minor</code>) כדי לקבל סטטוס לכל אקספלויט.';
    } else if (counts.likely > 0) {
      sentence = 'לפי הנתונים שהוזנו, <strong>' + counts.likely + ' אקספלויט(ים) בטווח פגיע</strong>. בדוק את הפורטים התואמים למטה וּודא שה-build, ה-KMI וה-offsets שלך תואמים לפני כל ניסיון.';
    } else if (counts.check > 0) {
      sentence = 'אין התאמה ודאית: <strong>' + counts.check + ' פריט(ים) דורשים בדיקה</strong> — הפגיעוּת תלויה ב-build, ב-KMI, בצ\'יפסט, ב-SPL או בקונפיגורציית הקרנל. קרא את ההסבר בכל כרטיס.';
    } else if (counts.unknown > 0) {
      sentence = 'לא נמצאו התאמות ודאיות, ו-' + counts.unknown + ' פריט(ים) במצב "לא ידוע" — אין מידע מתועד שמאשר או שולל פגיעוּת.';
    } else {
      sentence = 'לפי הנתונים שהוזנו, האקספלויטים המתועדים אינם רלוונטיים למכשיר או שתוקנו בגרסה הזו.';
    }

    var html = '<section class="result-block">' +
      '<h3>סיכום ההתאמה</h3>' +
      '<div class="summary-facts">' + facts.join('') + '</div>' +
      (statusChips.length ? '<div class="status-row">' + statusChips.join('') + '</div>' : '') +
      '<p class="summary-line">' + sentence + '</p>';
    if (!d.kernel && ev.ports.length === 0 && ev.exploits.every(function (x) { return x.status === 'na' || x.pendingKernel; })) {
      html += '<p class="summary-line">הנתונים שהוזנו לא הספיקו להתאמה ממוקדת — נסה להוסיף דגם, קרנל או צ\'יפסט.</p>';
    }
    html += '</section>';
    return html;
  }

  /* ============================================================
     כרטיסי אקספלויטים
     ============================================================ */
  function exploitCard(x) {
    var m = x.meta, st = STATUS[x.status] || STATUS.unknown;
    var label = x.pendingKernel ? 'ממתין לקרנל' : st.label;
    var cls = x.pendingKernel ? 'info' : st.chip;
    var repo = safeUrl(m.repo), docs = safeUrl(m.docs);
    var title = repo
      ? '<a class="rc-title" href="' + esc(repo) + '" target="_blank" rel="noopener">' + esc(m.name) + ' ↗</a>'
      : '<span class="rc-title">' + esc(m.name) + '</span>';
    var chips = [chip(CAT_LABEL[m.category] || m.category, ''), chip(m.tag, '')];
    if (m.cve) chips.unshift(chip(m.cve, 'info'));
    chips.push(channelChip(m));
    if (m.shizuku) chips.push(chip('דורש Shizuku', 'warn'));
    var req = (m.req || []).map(function (r) { return chip(r, ''); }).join('');
    var links = [];
    if (repo) links.push(extLink(repo, 'מאגר הכלי'));
    if (docs) links.push(extLink(docs, 'תיעוד מלא'));
    return '<article class="result-card' + (x.status === 'patched' ? ' is-patched' : '') + '">' +
      '<div class="rc-head">' + chip(label, cls) + title + '</div>' +
      '<div class="chips">' + chips.join('') + '</div>' +
      (x.reason ? '<p class="rc-reason">' + esc(x.reason) + '</p>' : '') +
      (m.result ? '<div class="rc-result">' + esc(m.result) + '</div>' : '') +
      (req ? '<div class="rc-req">' + req + '</div>' : '') +
      (m.note ? '<p class="rc-note">' + esc(m.note) + '</p>' : '') +
      (links.length ? '<div class="rc-links">' + links.join('') + '</div>' : '') +
      '</article>';
  }

  function exploitsHtml(ev) {
    var active = ev.exploits.filter(function (x) { return x.status !== 'na'; });
    var inactive = ev.exploits.filter(function (x) { return x.status === 'na'; });
    var html = '<section class="result-block">' +
      '<h3>אקספלויטים מתועדים <span class="count">' + active.length + '</span></h3>' +
      '<p class="block-sub">הסטטוס נגזר מגרסת הקרנל, הצ\'יפסט, גרסת Android, ה-SPL והדגם — לפי מה שמתועד בריפו. ' +
      'התג <strong>ערוץ</strong> מציין מה נדרש כדי להריץ את הכלי: אפליקציה בלבד, shell (ADB בכבל, ADB אלחוטי או Shizuku) או bootloader. ' +
      '"כנראה פגיע" פירושו שהגרסה בטווח פגיע, אך עדיין נדרשים פורט/offsets ל-build המדויק. "לא ידוע" פירושו שאין מספיק מידע — לא שהמכשיר בטוח.</p>';
    if (active.length) html += active.map(exploitCard).join('');
    else html += '<p class="empty-msg">' + (ev.device.channel ? 'אין אקספלויטים מתועדים בערוץ שנבחר. ' : '') + 'אין פריטים פעילים להצגה לפי הנתונים שהוזנו.</p>';
    if (inactive.length) {
      html += '<details class="more-details"><summary>הצג פריטים לא רלוונטיים למכשיר (' + inactive.length + ')</summary>' +
        inactive.map(exploitCard).join('') + '</details>';
    }
    html += '</section>';
    return html;
  }

  /* ============================================================
     פורטים
     ============================================================ */
  function portCard(item) {
    var p = item.meta;
    var fam = FAMILY[p.family] || { label: p.family, chip: 'info' };
    var chips = [chip(fam.label, fam.chip), channelChip(p)];
    if (p.verified) chips.push(chip('מאומת על מכשיר', 'ok'));
    if (p.nonRoot) chips.push(chip('לא ל-root עצמאי — מחקר', 'warn'));
    if (p.shizuku) chips.push(chip('דורש Shizuku', 'warn'));
    if (p.specific) chips.push(chip('פורט ממוקד דגם', ''));
    var reasons = item.reasons.map(function (r) { return chip(r, 'info'); }).join('');
    var url = safeUrl(p.url), docs = safeUrl(p.docs);
    var title = url
      ? '<a class="rc-title" href="' + esc(url) + '" target="_blank" rel="noopener">' + esc(p.name) + ' ↗</a>'
      : '<span class="rc-title">' + esc(p.name) + '</span>';
    return '<article class="result-card">' +
      '<div class="rc-head">' + title + '</div>' +
      '<div class="chips">' + chips.join('') + '</div>' +
      '<div class="rc-req">' + reasons + '</div>' +
      '<p class="rc-note">' + esc(p.note) + '</p>' +
      (docs ? '<div class="rc-links">' + extLink(docs, 'תיעוד בריפו') + '</div>' : '') +
      '</article>';
  }

  function portsHtml(ev) {
    var direct = [], other = [];
    ev.ports.forEach(function (p) {
      if (p.reasons.indexOf('לפי דגם') >= 0) direct.push(p); else other.push(p);
    });
    var html = '<section class="result-block">' +
      '<h3>פורטים ואפליקציות מותאמים <span class="count">' + ev.ports.length + '</span></h3>' +
      '<p class="block-sub">פורטים קהילתיים מתוך TOOLS.md והאתר. "לפי דגם" = הדגם/שם הקוד/מספר הדגם שזוהה בטקסט; השאר תואמים לפי יצרן, ענף קרנל או שהם כלים כלליים. ' +
      'התג <strong>ערוץ</strong> מציין אם הפורט רץ כאפליקציה בלבד או דורש shell (ADB/Shizuku). ' +
      'כל פורט דורש אימות מול ה-build המדויק של המכשיר לפני שימוש.</p>';

    html += '<h4 class="sub-h">תואמים לדגם <span class="count">' + direct.length + '</span></h4>';
    if (direct.length) {
      html += direct.map(portCard).join('');
    } else {
      html += '<p class="empty-msg">' +
        (ev.device.channel
          ? 'אין פורט שתואם גם לדגם וגם לערוץ שנבחר. '
          : '') +
        (ev.device.model
          ? 'לא נמצא פורט שמזכיר את הדגם שהזנת. נסה שם דגם או שם קוד אחר, או השאר את שדה הדגם ריק כדי לראות פורטים של היצרן.'
          : 'לא הוזן דגם — הזן דגם או שם קוד כדי לראות פורטים ממוקדים.') +
        '</p>';
    }
    if (other.length) {
      html += '<h4 class="sub-h">התאמות כלליות — יצרן, ענף קרנל וכלים כלליים <span class="count">' + other.length + '</span></h4>' +
        other.map(portCard).join('');
    }
    html += '</section>';
    return html;
  }

  /* ============================================================
     מחקרים, היסטוריה והערות
     ============================================================ */
  function researchCard(x) {
    var m = x.meta, st = STATUS[x.status] || STATUS.info;
    var repo = safeUrl(m.repo), docs = safeUrl(m.docs);
    var title = repo
      ? '<a class="rc-title" href="' + esc(repo) + '" target="_blank" rel="noopener">' + esc(m.name) + ' ↗</a>'
      : '<span class="rc-title">' + esc(m.name) + '</span>';
    var chips = [chip(m.kind, ''), channelChip(m)];
    if (m.cve) chips.unshift(chip(m.cve, 'info'));
    var links = [];
    if (repo) links.push(extLink(repo, 'מאגר / מקור'));
    if (docs) links.push(extLink(docs, 'מחקרים וכלים מוגבלים'));
    return '<article class="result-card' + (x.status === 'patched' ? ' is-patched' : '') + '">' +
      '<div class="rc-head">' + chip(st.label, st.chip) + title + '</div>' +
      '<div class="chips">' + chips.join('') + '</div>' +
      (x.reason ? '<p class="rc-reason">' + esc(x.reason) + '</p>' : '') +
      (links.length ? '<div class="rc-links">' + links.join('') + '</div>' : '') +
      '</article>';
  }

  function researchHtml(list) {
    return '<section class="result-block">' +
      '<h3>מחקרים וכלים מוגבלים <span class="count">' + list.length + '</span></h3>' +
      '<p class="block-sub">פריטים שאינם נותנים root מלא בעצמם, או שאין להם כלי root פומבי — מוצגים לפי התאמה לנתונים שהוזנו.</p>' +
      list.map(researchCard).join('') +
      '</section>';
  }

  function historyHtml(history) {
    if (!history.length) return '';
    return '<section class="result-block">' +
      '<h3>אקספלויטים היסטוריים <span class="count">' + history.length + '</span></h3>' +
      '<p class="block-sub">אזכור בלבד — כלים מלפני שנים, מתוקנים ברוב המכשירים. טבלת ההיסטוריה המלאה נמצאת ב<a href="index.html#legacy">דף הבית</a>.</p>' +
      history.map(function (h) {
        return '<article class="result-card"><div class="rc-head">' + chip('היסטורי', '') +
          '<span class="rc-title">' + esc(h.name) + '</span></div>' +
          '<p class="rc-note">' + esc(h.note) + '</p></article>';
      }).join('') +
      '</section>';
  }

  function footnoteHtml(ev) {
    var repo = safeUrl(DATA.REPO) || 'https://github.com/unisocsu/nobootloader-root-toolkit';
    return '<div class="finder-footnote">' +
      '<div class="shared-url">קישור ישיר לתוצאות: <code>' + esc(location.href) + '</code> ' +
      '<button type="button" class="btn btn-ghost copy-url-btn" data-copy-url>העתק קישור</button></div>' +
      '<p>המנוע סטטי לחלוטין: אין שליחת נתונים, אין cookies ואין שמירה. הנתונים נגזרו מתוך ' +
      '<a href="' + esc(repo) + '/blob/main/TOOLS.md" target="_blank" rel="noopener">TOOLS.md</a>, ' +
      '<a href="index.html">דף הבית</a> וקבצי <code>docs/</code> בריפו. ' +
      'תוצאה "לא ידוע" משמעה שאין מספיק מידע מתועד — לא שהמכשיר או הקרנל בטוחים. ' +
      'אין באמור אישור לפעולה או המלצה להפעיל כלי על מכשיר שאינו שלך.</p>' +
      '</div>';
  }

  /* ============================================================
     חיווט הטופס
     ============================================================ */
  function readInput() {
    return {
      manufacturer: el.mfr.value,
      model: el.model.value.trim(),
      android: el.android.value,
      kernelRaw: el.kernel.value.trim(),
      chipset: el.chipset.value,
      splRaw: el.spl.value.trim(),
      channel: el.channel.value,
      shizuku: el.shizuku.checked
    };
  }

  function setForm(data) {
    el.mfr.value = data.manufacturer || '';
    el.model.value = data.model || '';
    el.android.value = data.android == null || data.android === '' ? '' : String(data.android);
    el.kernel.value = data.kernelRaw || '';
    el.chipset.value = data.chipset || '';
    el.spl.value = data.splRaw || '';
    el.channel.value = data.channel || '';
    el.shizuku.checked = !!data.shizuku;
  }

  function buildQuery(inp) {
    var p = new URLSearchParams();
    if (inp.manufacturer) p.set('mfr', inp.manufacturer);
    if (inp.model) p.set('model', inp.model);
    if (inp.android !== '' && inp.android != null) p.set('android', String(inp.android));
    if (inp.kernelRaw) p.set('kernel', inp.kernelRaw);
    if (inp.chipset) p.set('chipset', inp.chipset);
    if (inp.splRaw) p.set('spl', inp.splRaw);
    if (inp.channel) p.set('channel', inp.channel);
    if (inp.shizuku) p.set('shizuku', '1');
    return p.toString();
  }

  function syncUrl(inp, ran) {
    var q = ran ? buildQuery(inp) : '';
    try {
      history.replaceState(null, '', location.pathname + (q ? '?' + q : ''));
    } catch (err) { /* file:// או דפדפן ישן — לא חובה */ }
  }

  function showError(text) {
    el.msg.textContent = text;
    el.msg.hidden = false;
  }
  function clearError() {
    el.msg.textContent = '';
    el.msg.hidden = true;
  }

  function render(ev) {
    var html = summaryHtml(ev) + exploitsHtml(ev) + portsHtml(ev);
    if (ev.research.length) html += researchHtml(ev.research);
    html += historyHtml(ev.history);
    html += footnoteHtml(ev);
    el.results.innerHTML = html;
    el.placeholder.hidden = true;
    el.results.hidden = false;
  }

  function run(opts) {
    opts = opts || {};
    var inp = readInput();
    var ev = filterByChannel(E.evaluate(inp));
    if (!ev.hasAnyInput) {
      if (opts.fromSubmit || opts.fromExample) {
        showError("מלא לפחות שדה אחד — יצרן, דגם, גרסת Android, קרנל או צ'יפסט — כדי להתחיל.");
      }
      return false;
    }
    clearError();
    syncUrl(inp, true);
    render(ev);
    if (opts.scroll && el.results.scrollIntoView) {
      el.results.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
    return true;
  }

  function init() {
    el.form = $('finder-form');
    el.mfr = $('f-mfr');
    el.model = $('f-model');
    el.android = $('f-android');
    el.kernel = $('f-kernel');
    el.chipset = $('f-chipset');
    el.spl = $('f-spl');
    el.channel = $('f-channel');
    el.shizuku = $('f-shizuku');
    el.reset = $('finder-reset');
    el.msg = $('finder-msg');
    el.results = $('finder-results');
    el.placeholder = $('finder-placeholder');
    el.datalist = $('finder-models');
    if (!el.form || !el.mfr) return;

    MODELS.forEach(function (m) {
      var o = document.createElement('option');
      o.value = m;
      el.datalist.appendChild(o);
    });

    el.form.addEventListener('submit', function (e) {
      e.preventDefault();
      run({ fromSubmit: true, scroll: true });
    });

    el.reset.addEventListener('click', function () {
      el.form.reset();
      clearError();
      el.results.hidden = true;
      el.results.innerHTML = '';
      el.placeholder.hidden = false;
      syncUrl({}, false);
      if (el.mfr.focus) el.mfr.focus();
    });

    Array.prototype.forEach.call(document.querySelectorAll('.example-chip'), function (btn) {
      btn.addEventListener('click', function () {
        var ds = btn.dataset || {};
        setForm({
          manufacturer: ds.mfr || '', model: ds.model || '', android: ds.android || '',
          kernelRaw: ds.kernel || '', chipset: ds.chipset || '', splRaw: ds.spl || '',
          channel: ds.channel || '', shizuku: ds.shizuku === '1'
        });
        run({ fromExample: true, scroll: true });
      });
    });

    el.results.addEventListener('click', function (e) {
      var btn = e.target && e.target.closest ? e.target.closest('[data-copy-url]') : null;
      if (!btn || !navigator.clipboard || !navigator.clipboard.writeText) return;
      navigator.clipboard.writeText(location.href).then(function () {
        btn.textContent = 'הועתק ✓';
        setTimeout(function () { btn.textContent = 'העתק קישור'; }, 1800);
      }).catch(function () { /* clipboard denied */ });
    });

    /* טעינה מפרמטרי URL (קישור משותף) */
    var p = new URLSearchParams(location.search);
    if (p.toString()) {
      var data = {
        manufacturer: p.get('mfr') || '',
        model: p.get('model') || '',
        android: p.get('android') || '',
        kernelRaw: p.get('kernel') || '',
        chipset: p.get('chipset') || '',
        splRaw: p.get('spl') || '',
        channel: p.get('channel') || '',
        shizuku: p.get('shizuku') === '1' || p.get('shizuku') === 'true'
      };
      setForm(data);
      run({});
    }
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
