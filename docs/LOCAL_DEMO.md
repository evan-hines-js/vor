# Demo Vor on one Mac

Alice owns a shared vault. Bob joins it and sends a change back. Carol starts with only her personal vault, then joins later so you can see what a new member receives. All three run the same desktop binary. Use made-up logins and passwords for the demo.

## Launch the three copies

From the repository root in Terminal, build the desktop app with its default networking features and create three demo homes.

```sh
cargo build --locked -p vor-desktop
mkdir -p ~/vor-test/{alice,bob,carol}
```

Run these lines **one at a time** so you know whose window just opened. In each new window, choose **Make my vault**, give that person a demo password, and place the window before launching the next copy.

```sh
HOME=~/vor-test/alice ./target/debug/vor-desktop &
HOME=~/vor-test/bob   ./target/debug/vor-desktop &
HOME=~/vor-test/carol ./target/debug/vor-desktop &
```

Each assignment sets `HOME` for that process alone. Alice's vault data lives in `~/vor-test/alice/.vor`, Bob's in `~/vor-test/bob/.vor`, and Carol's in `~/vor-test/carol/.vor`. If you've used these directories before, unlock the existing homes. Keep the demo windows open and unlocked while sharing.

## Share a login with Bob

1. **Alice** — In **Personal**, add a login called `Alice only`. Open the vault switcher and choose **Start a shared vault…**. With the new shared vault selected, add a second login called `Demo wiki` with the password `demo-one`. The selected vault determines which entry Bob will receive.
2. **Alice** — Choose **Share vault** and confirm **Go online** if asked. Select **Read and write**, then **Create invitation**. Choose **Copy invitation**.
3. **Bob** — Open the vault switcher, choose **Join with an invitation…**, paste the invitation, and press **Request access**. If the request is waiting offline, press **Sync** and confirm **Go online**. Leave Bob's join code visible.
4. **Alice** — Close the invitation with **Done** and open **Members** in the shared vault. Find Bob's pending request and compare all six groups of four digits with Bob's window. If they match, choose **Codes match…**, then **Let them in**, and complete any approval prompt. If they differ, leave the request unapproved. With a remote guest, compare codes on a separate channel, such as a phone call.
5. **Bob** — Once admitted, open the shared vault. Press **Sync** if needed. Open `Demo wiki` and reveal the password. It should read `demo-one`. A search for `Alice only` should find nothing.
6. **Bob** — Change the shared login's password to `demo-two` and save it. Sync the shared vault in Bob's window, then in Alice's. Open `Demo wiki` on Alice's side and reveal the password. Seeing `demo-two` confirms that changes travel both ways.

## Bring Carol in later

Open Carol's vault switcher. She should see only **Personal**. To let her see what Alice and Bob already share, have Alice create a **fresh invitation** with **Read-only** access. Each invitation works once and expires after a day. Repeat the join and code comparison using Carol's window. After syncing, Carol should be able to read `demo-two` in `Demo wiki`. Her role gives her no editing rights.

## Why you can leave the router alone

The windows are local, but sharing uses the real Tor network. Each online copy uses Vor's built-in Tor client to make outbound connections. When Bob reaches Alice's onion service, both sides build circuits out to a rendezvous relay. A home router doing source network address translation (SNAT) can carry the return traffic over those established connections. Alice and Bob can share one public IP, or sit behind different routers, even with carrier-grade NAT. Neither person needs a public IP of their own, an inbound firewall rule, or a forwarded port. [How Tor onion services work](https://community.torproject.org/onion-services/overview/)

If a request or edit takes time, keep Alice and the guest online with the shared vault selected. Allow time for Tor to connect, then use **Sync** when its countdown permits. If the network blocks outbound Tor connections, sharing can stall even on the same Mac. You can still open and edit an unlocked vault offline.

Quit each copy when you're done. Running the same three launch commands later reopens the same demo homes.
