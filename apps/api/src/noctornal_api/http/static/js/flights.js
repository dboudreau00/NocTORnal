/* Identical GET requests that overlap share one round trip. */

/* Two panes that open together often ask the same thing (the roles table, a case's tags, the
 * waiting counts). While the first request is still out, a second identical read is answered
 * from it instead of being sent again. Nothing is kept once the request settles, so there is no
 * cache to go stale: a read that starts after the answer came back asks the server.
 *
 * A write ends every shared read at once, when it starts and again when it finishes. A read begun
 * before the write may not see it, so no read begun after the write joins one. The caller that
 * started a request gets the parsed body itself; every caller that joined it gets its own copy,
 * made before any of them runs, so one pane sorting or trimming its rows cannot change another's.
 */
const flights = new Map();

/** The parsed answer, copied; a body that cannot be copied is shared as it is. */
function copyOf(value) {
  if (value === null || typeof value !== 'object') return value;
  try {
    return structuredClone(value);
  } catch (_err) {
    return value;
  }
}

/** Runs `send()` for `key`, or joins the request already out for it. A failure reaches every
 *  caller as the same error. */
export function shared(key, send) {
  const out = flights.get(key);
  if (out) return new Promise((resolve, reject) => out.waiting.push({ resolve, reject }));
  const flight = { waiting: [] };
  flights.set(key, flight);
  const done = () => { if (flights.get(key) === flight) flights.delete(key); };
  return send().then(
    (value) => {
      done();
      for (const w of flight.waiting) w.resolve(copyOf(value));
      return value;
    },
    (err) => {
      done();
      for (const w of flight.waiting) w.reject(err);
      throw err;
    });
}

/** Ends every shared read: a write is starting or has finished. */
export function dropFlights() {
  flights.clear();
}
