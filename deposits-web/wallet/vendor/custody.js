// Whose a ledger is, read off the updates that decide it (DEP-04 §"Reading a long ledger",
// PROPOSED). This asks the relays; deposits_custody_wasm.js, built from deposits-core by
// deposits-custody-wasm/build-wasm.sh, keeps what counts and judges it, with the code of the
// command-line wallet.
import init, { Custody } from './deposits_custody_wasm.js';

const PAGE = 1000;
let ready;

// `fetchEvents(filter)` resolves to an array whose `whole` says that every relay asked has answered
// to its end. Anything less is no reading: what is missing may be what matters.
async function ask(fetchEvents, filter) {
  const events = await fetchEvents(filter);
  if (!events.whole) throw new Error('the relays did not finish answering');
  return events;
}

// Every event of `filter` carrying one of `ops`, the newest first, each page handed to `take`.
// False when one second holds more of one operation than a relay hands out at once: what is missing
// then cannot be asked for.
async function walk(fetchEvents, filter, ops, take) {
  const seen = new Set();
  const fresh = events => events.filter(e => !seen.has(e.id) && seen.add(e.id));
  let until, largest = 100, whole = true;
  for (;;) {
    const page = { ...filter, '#t': ops, limit: PAGE };
    if (until !== undefined) page.until = until;
    const events = await ask(fetchEvents, page);
    if (!events.length) return whole;
    largest = Math.max(largest, events.length);
    const oldest = events.reduce((t, e) => Math.min(t, e.created_at), Infinity);
    const now = fresh(events);
    if (now.length) { take(now); until = oldest; continue; }
    // Nothing new at or before that second: the end, or a second that holds more than a page.
    for (const op of ops) {
      const at = await ask(fetchEvents, { ...filter, '#t': [op], since: oldest, until: oldest, limit: PAGE });
      whole = whole && at.length < largest;
      take(fresh(at));
    }
    if (oldest <= 0) return whole;
    until = oldest - 1;
  }
}

// Bring `kept` (what this returned before, or nothing) up to date: { custody, at, read, why }.
// `read` is { operator, members, standbys, expiry, sequence, vacant, seated, height }, or null, and
// then `why` says why. Under one vault (DEP-23) `members` and `standbys` are the keys of the ledger's
// vault; `operator` is null while `vacant` (its operator was removed and no key is seated yet), and
// `seated` says that the operator is a vault key an OperatorSeat seated which has not yet rotated
// the vault: it still counts among `members`.
export async function readCustody(ledgerId, fetchEvents, kept = null, wasm = undefined) {
  ready ||= init(wasm === undefined ? undefined : { module_or_path: wasm });
  await ready;
  const started = Math.floor(Date.now() / 1000);
  const custody = kept ? kept.custody : new Custody(ledgerId);
  const take = events => custody.take(JSON.stringify(events));
  const base = { kinds: [9100], '#d': [ledgerId.slice(0, 16)] };
  const ops = JSON.parse(Custody.ops());
  try {
    // An update sent again keeps its first date: ten minutes of overlap.
    let from = kept && kept.at !== null ? { since: Math.max(0, kept.at - 600) } : {};
    let flooded = false;
    for (;;) {
      let found = 0;
      flooded = !(await walk(fetchEvents, { ...base, ...from }, ops, events => { found += take(events); })) || flooded;
      if (!custody.spilled() || !found) break;
      from = {};
    }
    // What the keys that send this ledger's updates sent is asked for apart, until they are known.
    while (flooded) {
      let found = 0;
      const authors = JSON.parse(custody.senders());
      if (!authors.length || !(await walk(fetchEvents, { ...base, authors }, ops, events => { found += take(events); }))) {
        throw new Error('the relays hold more of its updates of one second than they hand out');
      }
      if (!found) break;
    }
    for (const author of JSON.parse(custody.custodians())) {
      take(await ask(fetchEvents, { ...base, authors: [author], limit: Custody.newest() }));
    }
    for (;;) {
      const read = JSON.parse(custody.read());
      if (read.wants) {
        take(await ask(fetchEvents, { ...base, '#n': read.wants.map(String) }));
        continue;
      }
      if (read.unread) return { custody, at: started, read: null, why: read.unread };
      return { custody, at: started, read, why: null };
    }
  } catch (e) {
    // what was read stands, and is read on from where it was known to be whole
    return { custody, at: kept ? kept.at : null, read: null, why: e.message };
  }
}
