"""web-wallet-to-cli.py STATE.json DIR : the web wallet's stored state as a data directory of deposits-wallet.

STATE.json is what the web wallet kept in the browser (local storage, `deposits-wallet-state`), as its page
saves it.  DIR must not exist.  Both hold the key to the deposits: DIR and what is in it is made readable by you
alone, and so is STATE.json."""
import sys, json, os, re, hashlib

if len(sys.argv) != 3: sys.exit(__doc__)
path, out = sys.argv[1:]
os.umask(0o077)
os.chmod(path, 0o600)
state = json.load(open(path))
if not re.fullmatch('[0-9a-f]{64}', state.get('seed') or ''): sys.exit(path + ' holds no seed')
deposits = []
for d in state.get('deposits') or []:
    descriptor = d.get('descriptor') or 'pk(%s)' % d['deposit_pubkey']
    deposits.append(dict(alias=d['alias'], ledger_id=d['ledger_id'], descriptor=descriptor,
                         deposit_id=hashlib.sha256(descriptor.encode()).hexdigest()[:32],
                         key_index=d.get('key_index') or 0, status='funded'))
os.makedirs(out)
for name, text in (('seed.hex', state['seed']), ('deposits.json', json.dumps(deposits, indent=1)),
                   ('deposit_key_index.txt', str(max([state.get('keyIndex') or 0] + [d['key_index'] + 1 for d in deposits])))):
    with open(os.path.join(out, name), 'w') as f: f.write(text)
# Names and addresses in the file may come from strangers' advertisements.
plain = lambda s: re.sub(r'[^\x20-\x7e]', '?', str(s))
relays = [r for r in [state.get('ledgerRelay')] + (state.get('relays') or []) if re.fullmatch(r'wss?://[\w.:/-]+', r or '')]
print('%d deposits written to %s' % (len(deposits), out))
for d in deposits: print('  %-16s on ledger %s' % (plain(d['alias']), plain(d['ledger_id'])))
print('Add to every command: --network %s%s' % (plain(state.get('network') or 'bitcoin'), ' --relay ' + relays[0] if relays else ''))
if relays[1:]: print('Other relays this wallet used: ' + ' '.join(relays[1:]))
