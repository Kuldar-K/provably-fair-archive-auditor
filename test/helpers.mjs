/* Tiny zero-dependency test harness: each *.test.mjs runs in its own process. */
let passed = 0, failed = 0;

export async function test(name, fn) {
  try {
    await fn();
    passed++;
    console.log('  ok   ' + name);
  } catch (e) {
    failed++;
    console.log('  FAIL ' + name);
    console.log('       ' + String(e && e.stack || e).split('\n').slice(0, 5).join('\n       '));
  }
}
export function ok(cond, msg) {
  if (!cond) throw new Error(msg || 'expected truthy');
}
export function eq(a, b, msg) {
  const sa = JSON.stringify(a), sb = JSON.stringify(b);
  if (sa !== sb) throw new Error((msg || 'not equal') + ': got ' + sa + ' expected ' + sb);
}
export function close(a, b, eps, msg) {
  if (!(Math.abs(a - b) <= eps)) throw new Error((msg || 'not close') + ': ' + a + ' vs ' + b + ' (eps ' + eps + ')');
}
export function throws(fn, msg) {
  let threw = false;
  try { fn(); } catch (e) { threw = true; }
  if (!threw) throw new Error(msg || 'expected function to throw');
}
export function summary(name) {
  console.log(`  ${passed} passed, ${failed} failed`);
  if (failed) process.exitCode = 1;
}
