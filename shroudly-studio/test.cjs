// Dependency-free smoke tests for the simulated interface; no engine or network access.
const fs = require('fs');
const vm = require('vm');
const assert = require('assert');
const path = require('path');
const dir = __dirname;
const source = fs.readFileSync(path.join(dir, 'app.js'), 'utf8');
const native = fs.readFileSync(path.join(dir, '../core/shroudly/src/strategy.c'), 'utf8');
const expected = [...native.matchAll(/add\("([^"]+)",\s*"([^"]+)"\)/g)].map(m => [m[1], m[2]]);
const handlers = {}, root = {innerHTML: ''}, screen = {scrollTop: 0};
const timers = new Map(); let next = 0;
const ctx = {
  document: { getElementById: id => id === 'app' ? root : screen,
    addEventListener: (n, f) => { handlers[n] = f; }, querySelector: () => null,
    createElement: () => ({remove(){}}), body: {appendChild(){}} },
  navigator: {}, console,
  setTimeout: fn => { timers.set(++next, fn); return next; }, clearTimeout: id => timers.delete(id),
};
vm.createContext(ctx); vm.runInContext(source, ctx);
const actual = JSON.parse(vm.runInContext('JSON.stringify(internalPresets)', ctx));
assert.deepStrictEqual(actual, expected, 'native preset names/formulas must match');
assert.strictEqual(actual.length, 37);
function click(selector, dataset) { handlers.click({target:{closest: s => s === selector ? {dataset} : null}}); }
function set(key, value) { click('[data-set]', {set:key, value}); }
function action(name) { click('[data-action]', {action:name}); }
function flush() { const tasks = [...timers.values()]; timers.clear(); tasks.forEach(f => f()); }
assert(root.innerHTML.includes('زنجیره‌سازی خروج'));
click('[data-tab]', {tab:'network'}); assert(root.innerHTML.includes('تنظیمات شبکه'));
action('open-suite'); set('chain','WARP'); assert(root.innerHTML.includes('نشست نمونهٔ فعلی'));
action('reconnect'); assert(root.innerHTML.includes('تنظیم ذخیره‌شده با نشست نمونه همگام است'));
action('show-internal'); assert(root.innerHTML.includes('ech-disorder'));
click('[data-internal]', {internal:'tlsrec(ech),split(alpn)'}); assert(root.innerHTML.includes('Custom DSL'));
set('scanScenario','timeout'); action('start-scan'); flush(); assert(root.innerHTML.includes('مهلت نتیجهٔ نمونه پایان یافت'));
set('scanScenario','no-exact'); action('start-scan'); flush(); assert(root.innerHTML.includes('معادل دقیق'));
set('scanScenario','success'); action('start-scan'); flush(); action('confirm-scan'); assert(root.innerHTML.includes('پیش از اعمال پیشنهاد نمونه'));
action('apply-scan'); assert(root.innerHTML.includes('Multi-TLSRec'));
set('scanScenario','success'); action('start-scan'); action('network-change'); assert(root.innerHTML.includes('شبکه در حین آزمون'));
set('healthScenario','silent-stall'); assert(root.innerHTML.includes('احتمال توقف خاموش'));
action('reset'); assert(root.innerHTML.includes('زنجیره‌سازی خروج'));
console.log('OK: 37 presets match native; navigation, applied settings, scan states, confirmation, network change, diagnostics, and reset.');
