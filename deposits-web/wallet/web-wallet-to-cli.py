"""web-wallet-to-cli.py STATE.json DIR : the web wallet's stored state as a data directory of deposits-wallet.

STATE.json is what the web wallet kept in the browser (local storage, `deposits-wallet-state`), as its page
saves it.  DIR must not exist.  Both hold the key to the deposits: DIR and what is in it is made readable by you
alone, and so is STATE.json.

What the web wallet kept of its offers and invoices is written to DIR/web-evidence.json.  An offer proves a payment
that was never credited (`deposits-wallet prove-payment`) only with the operator's own signature on it, and the web
wallet never kept that signature: its offers go along with their deposits only where one has it."""
import sys, json, os, re, hashlib

if len(sys.argv) != 3: sys.exit(__doc__)
path, out = sys.argv[1:]
os.umask(0o077)
os.chmod(path, 0o600)
state = json.load(open(path))
if not re.fullmatch('[0-9a-f]{64}', state.get('seed') or ''): sys.exit(path + ' holds no seed')
evidence = [e for e in state.get('evidence') or [] if isinstance(e, dict)]
offers_kept = [e for e in evidence if e.get('type') == 'offer' and e.get('funding_address')]
# without the operator's signature an offer is not the operator's, and proves nothing (DEP-10)
loose = [e for e in offers_kept if e.get('operator_signature')]
deposits = []
for d in state.get('deposits') or []:
    descriptor = d.get('descriptor') or 'pk(%s)' % d['deposit_pubkey']
    deposits.append(dict(alias=d['alias'], ledger_id=d['ledger_id'], descriptor=descriptor,
                         deposit_id=hashlib.sha256(descriptor.encode()).hexdigest()[:32],
                         key_index=d.get('key_index') or 0, status='funded'))
    ours = lambda e: e.get('ledger_id') == d['ledger_id'] and (e.get('descriptor') == descriptor or e.get('deposit_alias') == d['alias'])
    offers = [dict(e, descriptor=descriptor) for e in loose if ours(e)]
    loose = [e for e in loose if not ours(e)]
    loose = [e for e in loose if e not in offers]
    if offers: deposits[-1].update(offer=offers[-1], offers=offers)
os.makedirs(out)
for name, text in (('seed.hex', state['seed']), ('deposits.json', json.dumps(deposits, indent=1)),
                   ('deposit_key_index.txt', str(max([state.get('keyIndex') or 0] + [d['key_index'] + 1 for d in deposits])))):
    with open(os.path.join(out, name), 'w') as f: f.write(text)
if evidence:
    with open(os.path.join(out, 'web-evidence.json'), 'w') as f: json.dump(evidence, f, indent=1)
# An offer to a deposit the wallet no longer lists: `prove-payment --offer FILE` takes it by itself.
for i, e in enumerate(loose):
    with open(os.path.join(out, 'offer-%d.json' % (i + 1)), 'w') as f: json.dump(e, f, indent=1)
# Names and addresses in the file may come from strangers' advertisements.
plain = lambda s: re.sub(r'[^\x20-\x7e]', '?', str(s))
relays = [r for r in [state.get('ledgerRelay')] + (state.get('relays') or []) if re.fullmatch(r'wss?://[\w.:/-]+', r or '')]
print('%d deposits written to %s' % (len(deposits), out))
for d in deposits: print('  %-16s on ledger %s' % (plain(d['alias']), plain(d['ledger_id'])))
for d in deposits:
    if 'offers' in d: print('  %-16s has %d offers: they prove a payment that is never credited' % (plain(d['alias']), len(d['offers'])))
unsigned = len(offers_kept) - len([e for e in offers_kept if e.get('operator_signature')])
if unsigned: print('  %d offers the web wallet kept carry no signature of their operator: they prove nothing (web-evidence.json has them)' % unsigned)
for i, e in enumerate(loose): print('  offer-%d.json     an offer to a deposit not in the list, on ledger %s' % (i + 1, plain(e.get('ledger_id'))))
print('Add to every command: --network %s%s' % (plain(state.get('network') or 'bitcoin'), ' --relay ' + relays[0] if relays else ''))
if relays[1:]: print('Other relays this wallet used: ' + ' '.join(relays[1:]))
