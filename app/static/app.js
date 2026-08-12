const THEMES = ['auto', 'light', 'dark'];
const ICONS = {'auto': '🌓', 'light': '☀️', 'dark': '🌙'};

function getTheme() { return localStorage.getItem('theme') || 'auto'; }

function applyTheme(theme) {
  document.documentElement.setAttribute('data-theme', theme);
  const btn = document.getElementById('theme-btn');
  if (btn) btn.textContent = ICONS[theme];
}

function cycleTheme() {
  const current = getTheme();
  const next = THEMES[(THEMES.indexOf(current) + 1) % THEMES.length];
  localStorage.setItem('theme', next);
  applyTheme(next);
}

// ── Custom select ────────────────────────────────────────
class CustomSelect {
  constructor(sel) {
    if (sel._csInit) return;
    sel._csInit = true;
    this.sel = sel;
    this._build();
    this._bindEvents();
    this._sync();
  }

  _build() {
    const sel = this.sel;
    sel.style.cssText = 'display:none';

    this.wrap = document.createElement('div');
    this.wrap.className = 'cselect';

    this.trigger = document.createElement('div');
    this.trigger.className = 'cselect-trigger';
    this.trigger.tabIndex = 0;
    this.trigger.setAttribute('role', 'combobox');
    this.trigger.setAttribute('aria-expanded', 'false');

    this.valueEl = document.createElement('span');
    this.valueEl.className = 'cselect-value';

    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    svg.setAttribute('class', 'cselect-chevron');
    svg.setAttribute('viewBox', '0 0 12 8');
    svg.setAttribute('fill', 'none');
    svg.setAttribute('aria-hidden', 'true');
    const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
    path.setAttribute('d', 'M1 1.5l5 5 5-5');
    path.setAttribute('stroke', 'currentColor');
    path.setAttribute('stroke-width', '1.5');
    path.setAttribute('stroke-linecap', 'round');
    path.setAttribute('stroke-linejoin', 'round');
    svg.appendChild(path);

    this.trigger.append(this.valueEl, svg);

    this.dropdown = document.createElement('div');
    this.dropdown.className = 'cselect-dropdown';

    this.wrap.append(this.trigger, this.dropdown);
    sel.insertAdjacentElement('beforebegin', this.wrap);
    this.wrap.appendChild(sel);
  }

  _buildOptions(filter) {
    // Drop everything except the search box (added in _open).
    this.dropdown.querySelectorAll('.cselect-option, .cselect-divider, .cselect-empty').forEach(el => el.remove());

    const q = (filter || '').trim().toLowerCase();
    let lastIsConfigured = null;

    const opts = [...this.sel.options].filter(opt => {
      if (!q) return true;
      return opt.text.toLowerCase().indexOf(q) >= 0;
    });

    opts.forEach(opt => {
      const isConfigured = opt.dataset.configured === 'true';
      // Insert a "Configured / Available" divider when transitioning groups,
      // but only if the parent <select> actually flagged some options as
      // configured (so unrelated selects keep the simple flat layout).
      if (this._hasConfiguredOptions && lastIsConfigured !== null && lastIsConfigured !== isConfigured) {
        const div = document.createElement('div');
        div.className = 'cselect-divider';
        div.textContent = isConfigured ? '' : (this.sel.dataset.availableLabel || 'Disponibili');
        this.dropdown.appendChild(div);
      }
      lastIsConfigured = isConfigured;

      const div = document.createElement('div');
      div.className = 'cselect-option' +
        (opt.selected ? ' selected' : '') +
        (opt.disabled ? ' disabled' : '') +
        (isConfigured ? ' configured' : '');
      div.dataset.value = opt.value;
      div.textContent = opt.text;
      if (!opt.disabled) div.addEventListener('click', () => this._pick(opt.value));
      this.dropdown.appendChild(div);
    });

    if (opts.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'cselect-empty';
      empty.textContent = this.sel.dataset.noMatchLabel || 'Nessun risultato.';
      this.dropdown.appendChild(empty);
    }
  }

  _sync() {
    const opt = this.sel.options[this.sel.selectedIndex];
    this.valueEl.textContent = opt ? opt.text : '';
    this.valueEl.classList.toggle('cselect-placeholder', !(opt && opt.value));
  }

  _pick(value) {
    this.sel.value = value;
    this.sel.dispatchEvent(new Event('change', { bubbles: true }));
    this._sync();
    this._close();
  }

  _open() {
    // Reset dropdown contents
    this.dropdown.innerHTML = '';

    // Detect if any option was tagged as configured (data-configured="true").
    // When so, _buildOptions will insert a divider between the two groups
    // and rely on the option order coming from the server.
    this._hasConfiguredOptions = [...this.sel.options].some(o => o.dataset.configured === 'true');

    // Search box if there are enough options to make filtering useful.
    const totalOpts = this.sel.options.length;
    let searchInput = null;
    if (totalOpts > 6) {
      searchInput = document.createElement('input');
      searchInput.className = 'cselect-search';
      searchInput.type = 'search';
      searchInput.placeholder = this.sel.dataset.searchPlaceholder || 'Cerca…';
      searchInput.addEventListener('input', () => this._buildOptions(searchInput.value));
      searchInput.addEventListener('keydown', e => {
        if (e.key === 'Escape') { e.stopPropagation(); this._close(); return; }
        if (e.key === 'Enter') {
          e.preventDefault();
          const first = this.dropdown.querySelector('.cselect-option:not(.disabled)');
          if (first) this._pick(first.dataset.value);
        }
      });
      this.dropdown.appendChild(searchInput);
    }

    this._buildOptions('');

    // dropup if not enough space below
    const rect = this.wrap.getBoundingClientRect();
    const optCount = this.dropdown.querySelectorAll('.cselect-option').length;
    const estHeight = Math.min(280, optCount * 38 + 8 + (searchInput ? 44 : 0));
    this.wrap.classList.toggle('dropup', window.innerHeight - rect.bottom < estHeight);
    this.wrap.classList.add('open');
    this.trigger.setAttribute('aria-expanded', 'true');
    const selOpt = this.dropdown.querySelector('.selected');
    if (selOpt) selOpt.scrollIntoView({ block: 'nearest' });
    if (searchInput) setTimeout(() => searchInput.focus(), 0);
  }

  _close() {
    this.wrap.classList.remove('open', 'dropup');
    this.trigger.setAttribute('aria-expanded', 'false');
  }

  _toggle() { this.wrap.classList.contains('open') ? this._close() : this._open(); }

  _move(dir) {
    const opts = [...this.dropdown.querySelectorAll('.cselect-option:not(.disabled)')];
    const cur = opts.findIndex(o => o.classList.contains('selected'));
    const next = opts[Math.max(0, Math.min(opts.length - 1, cur + dir))];
    if (next) this._pick(next.dataset.value);
  }

  _bindEvents() {
    this.trigger.addEventListener('click', e => { e.stopPropagation(); this._toggle(); });
    this.trigger.addEventListener('keydown', e => {
      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); this._toggle(); }
      if (e.key === 'Escape') this._close();
      if (e.key === 'ArrowDown') { e.preventDefault(); this.wrap.classList.contains('open') ? this._move(1) : this._open(); }
      if (e.key === 'ArrowUp')   { e.preventDefault(); this.wrap.classList.contains('open') ? this._move(-1) : this._open(); }
    });
    this.wrap.addEventListener('click', e => e.stopPropagation());
    document.addEventListener('click', () => this._close());
    this.sel.addEventListener('change', () => this._sync());
  }
}

// ── Tag input ────────────────────────────────────────────
// Usage: <div class="tag-input" data-tag-input="hidden-input-id" tabindex="0">
//          <input type="text" placeholder="…">
//        </div>
//        <input type="hidden" id="hidden-input-id" name="field" value="a,b,c">
function initTagInputs(root) {
  (root || document).querySelectorAll('[data-tag-input]').forEach(wrap => {
    if (wrap._tagInit) return;
    wrap._tagInit = true;
    const hidden = document.getElementById(wrap.dataset.tagInput);
    const text   = wrap.querySelector('input[type="text"]');
    if (!hidden || !text) return;

    function sync() {
      hidden.value = [...wrap.querySelectorAll('.domain-tag')].map(t => t.dataset.value).join(',');
      text.required = wrap.querySelectorAll('.domain-tag').length === 0;
    }

    function addTag(raw) {
      const val = raw.trim().toLowerCase().replace(/,+$/, '');
      if (!val || wrap.querySelector(`.domain-tag[data-value="${CSS.escape(val)}"]`)) return;
      const tag = document.createElement('span');
      tag.className = 'domain-tag';
      tag.dataset.value = val;
      tag.textContent = val;
      tag.title = 'Clicca per rimuovere';
      tag.addEventListener('click', () => { tag.remove(); sync(); });
      wrap.insertBefore(tag, text);
      sync();
    }

    (hidden.value || '').split(',').forEach(v => { if (v.trim()) addTag(v.trim()); });
    sync();

    text.addEventListener('keydown', e => {
      if (e.key === 'Enter') { e.preventDefault(); addTag(text.value); text.value = ''; }
      if (e.key === 'Backspace' && !text.value) {
        const last = wrap.querySelector('.domain-tag:last-of-type');
        if (last) { last.remove(); sync(); }
      }
    });
    text.addEventListener('input', () => {
      if (text.value.endsWith(',') || text.value.endsWith(' ')) { addTag(text.value); text.value = ''; }
    });
    text.addEventListener('blur', () => { if (text.value.trim()) { addTag(text.value); text.value = ''; } });
    wrap.addEventListener('click', () => text.focus());
    wrap.addEventListener('focus', () => text.focus());
  });
}

function initCustomSelects(root) {
  (root || document).querySelectorAll('select:not([multiple])').forEach(s => {
    if (!s._csInit) new CustomSelect(s);
  });
}

// ── CSRF: attach token from <meta name="csrf-token"> to all HTMX/fetch mutations
function getCsrfToken() {
  const meta = document.querySelector('meta[name="csrf-token"]');
  return meta ? meta.getAttribute('content') : '';
}

document.body && document.body.addEventListener('htmx:configRequest', evt => {
  const method = (evt.detail.verb || '').toUpperCase();
  if (method && method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS') {
    evt.detail.headers['X-CSRF-Token'] = getCsrfToken();
  }
});

// Wrap fetch() so any code using it also gets the header for state-changing requests
(function wrapFetch() {
  const orig = window.fetch;
  if (!orig) return;
  window.fetch = function (input, init) {
    init = init || {};
    const method = (init.method || (typeof input === 'object' && input.method) || 'GET').toUpperCase();
    if (method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS') {
      init.headers = new Headers(init.headers || {});
      if (!init.headers.has('X-CSRF-Token')) {
        init.headers.set('X-CSRF-Token', getCsrfToken());
      }
    }
    return orig.call(this, input, init);
  };
})();

// ── Toasts: auto-remove from DOM after the CSS fade-out animation
document.addEventListener('animationend', function (e) {
  if (e.target.classList && e.target.classList.contains('toast') && e.animationName === 'toast-out') {
    e.target.remove();
  }
});

document.addEventListener('DOMContentLoaded', () => {
  applyTheme(getTheme());
  const btn = document.getElementById('theme-btn');
  if (btn) btn.addEventListener('click', cycleTheme);
  initCustomSelects();
  initTagInputs();
  // Re-bind htmx:configRequest now that body is ready (in case earlier listener missed it)
  document.body.addEventListener('htmx:configRequest', evt => {
    const method = (evt.detail.verb || '').toUpperCase();
    if (method && method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS') {
      evt.detail.headers['X-CSRF-Token'] = getCsrfToken();
    }
  });
});
