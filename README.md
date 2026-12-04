# 29. december — Zasebno šifrirano vabilo

Statična spletna stran z dvoslojnim lokalnim šifriranjem **AES-256-GCM (PBKDF2-HMAC-SHA256, 200.000 iteracij)**.

- Celotna osebna vsebina, voščila in morebitne fotografije/posnetki so v datoteki `docs/vault.json` shranjeni izključno v šifrirani obliki.
- Odklepanje poteka lokalno v brskalniku (Web Crypto API).
- Za kasnejše urejanje voščil ali dodajanje fotografije/avdia/videa odpri lokalno orodje `tools/uredi-voscila.html` v brskalniku, naloži `docs/vault.json`, uredi vsebino ter zamenjaj `docs/vault.json`.
