# ckeep in uFTP

Copied without changes from ckeep **0.8.3** (commit `c8c8d54`, MIT license, see `LICENSE`) plus the fix of the eviction
callback in `lru.c`/`lru.h` made in ckeep after it: only what `ckp_lru` needs
(`lru`, `map`, `hash`, `list`, `alloc`). Do not change these files here: fix them in ckeep and copy them again.
Used by `library/addressTable.c`. Not thread-safe.
