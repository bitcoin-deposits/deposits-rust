# The web wallet, rebuilt on the Rust wallet

Status: planned for after the release. The page in `deposits-web/wallet` is paused: it saves the wallet
stored in the browser to a file, and the command-line wallet takes over from there.

It was paused because the old page had its own copy of the protocol in JavaScript, and that copy checked
less than `deposits-wallet` does: who signed an answer, what a fee may be, whether a lock is on the
ledger's chain, whose ledger a deposit is on. What was found is in the register (cl-deposits,
`docs/ADVERSARIAL.md`, "web wallet").

The aim: the page decides nothing about money. It draws what one module tells it and passes on what the
user chose. The module is `deposits-wallet`'s own code, compiled for the browser.

1. **Split `deposits-wallet` into decisions and surroundings.** Payments, deposits and swaps are about
   5,700 lines in which checks are mixed with printing, files and waiting. Each action becomes a function
   that returns a result. The command line uses the same functions, so its tests keep covering them.
   Not before the release: this code is being proven as it is.
2. **Put interfaces around what differs:** the relay connection (`deposits-nostr`, about 7,000 lines, on
   native sockets and threads), files (43 places), the clock, the explorer. Open: whether the Nostr
   library compiles for the browser. If not, the module does the checking and the page only the sockets.
3. **The module** takes over replies, fees, locks, recovery and withdrawals. `deposits-custody-wasm` does
   the custody reading this way today (2.2 MB, on the branch `wallet-custody-read`).
4. **A new page:** open, receive, send, history, backup. No protocol code in JavaScript; a policy that
   names its scripts; what others wrote goes into the page as text only.
5. **The seed encrypted with a password,** by a key derived slowly enough to resist guessing, and unlocked
   for a limited time. On a host that never serves anything else. A backup, so that a forgotten password
   does not lose the deposits; and a way in for wallets stored unencrypted before.
6. **Tests:** those of the command line against the module too, every attack in the register's rows on the
   web wallet, and hostile events, in Chromium and Firefox.

Parts 1 and 2 are most of the work, and are worth having without a web wallet. First step: show a balance
in the browser through the module, nothing more.
