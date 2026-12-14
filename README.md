# Peeptree

Read-only plochý pohled na celý adresářový strom přes FUSE. Je určený pro forenzní procházení.

```
peeptree [VOLBY] <SOURCE> [MOUNTPOINT]
```

- Paralelně (rayon) projde `SOURCE` a všechny jeho podadresáře. Každý běžný soubor ukáže přímo v `MOUNTPOINT`.
- Pojmenování určuje `-n` / `--names`. Je deterministické, takže stejný strom dá vždy stejná jména:

  | Režim | Unikátní jméno | Opakující se jméno |
  |---|---|---|
  | `parent` (výchozí) | beze změny | `IMG_0001.JPG__large.jpg` (nadřazený adresář + jméno) |
  | `hash` | beze změny | `large~1a2b3c4d.jpg` (hash původní cesty) |
  | `path` | celá cesta: `photos__1__IMG_0001.JPG__large.jpg` | totéž |

  Pokud jméno není jednoznačné ani tak (např. `a/1/large.jpg` a `b/1/large.jpg`), přidá se hash: `1__large~1a2b3c4d.jpg`. Vygenerované jméno nikdy nepřebije skutečný soubor stejného jména. Příliš dlouhé cesty se zkracují zleva, takže jméno souboru zůstane celé.
- `--manifest FILE` zapíše TSV s mapováním `jméno → původní cesta, size, mode, uid, gid, mtime, ctime, dev, ino, nlink, content_type`. Soubor nesmí existovat a nesmí ležet uvnitř zdroje. Bez `MOUNTPOINT` se manifest vypíše na stdout (dry run).
- Symlinky, FIFO, sockety a zařízení se přeskakují (počty jsou v souhrnu). Symlinky se nikdy nenásledují.
- Odpojení: Ctrl-C v terminálu, kde peeptree běží.

## Filtrování

```sh
peeptree -t images,videos /src /mnt/flat            # předpřipravené skupiny, podle přípony
peeptree -t images -e e01,tar.gz /src /mnt/flat     # skupiny + vlastní přípony
peeptree -t images,videos -m any /src /mnt/flat     # podle přípony NEBO obsahu
peeptree --list-types                               # vypíše skupiny a jejich přípony
```

- **Skupiny:** `images`, `videos`, `audio`, `documents`, `archives`. Volby `-t` a `-e` se sčítají.
- **Přípony:** porovnává se konec jména bez ohledu na velikost písmen (`IMG.JPG` odpovídá `jpg`). Fungují i víceúrovňové přípony jako `tar.gz`.
- **`-m` / `--match`** určuje, jak se výběr posuzuje:

  | Režim | Rozhoduje | Poznámka |
  |---|---|---|
  | `name` (výchozí) | přípona | rychlé, obsah se nečte |
  | `content` | signatura souboru (magic bytes, prvních 8 KiB, crate [`infer`](https://crates.io/crates/infer)) | najde přejmenované soubory, vyřadí falešné přípony |
  | `any` | přípona **nebo** signatura | doporučeno pro forenzní práci |

  Při rozpoznávání podle obsahu se rozpoznaný MIME typ zapíše do sloupce `content_type` v manifestu. Souhrn uvede, kolik souborů prošlo jen díky obsahu, tedy kolik má jejich přípona neodpovídající obsahu. Formáty, které `infer` nezná (např. MPEG-TS `.mts`), se v režimu `content` nenajdou, v režimu `any` ano.
- **Kolize jmen** se počítají jen mezi soubory, které filtrem prošly.

## Ochrana důkazů

- **atime:** před čtením každého adresáře se kontrolují mount flagy. Pokud zdroj není `ro` ani `noatime`, nástroj odmítne pokračovat (lze přebít volbou `--allow-atime`). Na Linuxu se soubory navíc otevírají s `O_NOATIME`, pokud to jde. To platí i pro čtení signatur.
- **Připojení:** na Linuxu `ro,noexec,nosuid,nodev,noatime`, na macOS `ro` (backend FSKit další volby odmítal). Další volby jdou přidat přes `-o`. Zápis vrací `EROFS`. Zobrazená práva obsahují jen bity pro čtení, takže z pohledu nejde nic spustit. Původní mode je v manifestu.
- **Konzistence:** při otevření se ověří, že `dev/ino/size/mtime/ctime` odpovídají snapshotu ze skenu. Jinak vrátí `ESTALE`.

Příprava zdroje na Linuxu:

```sh
sudo mount --bind /evidence /mnt/ro
sudo mount -o remount,bind,ro,noatime /mnt/ro
peeptree --manifest ~/case/manifest.tsv /mnt/ro ~/case/flat
```

Na macOS obraz připojte jen pro čtení, například `hdiutil attach -readonly -nobrowse image.dmg`.

## Požadavky a build

- **Linux:** Rust 1.85+. Za běhu je potřeba `fusermount3` (balíček `fuse3`).
- **macOS:** macOS 27 a macFUSE 5.5+ s povoleným rozšířením souborového systému (Nastavení systému → Obecné → Přihlašovací položky a rozšíření). Používá se backend FSKit, kext není potřeba. macFUSE se načítá až za běhu, při buildu potřeba není.

```sh
cargo test
cargo build --release
```

### Křížový build pro macOS z Linuxu

Je potřeba `rustup target add aarch64-apple-darwin`, [Zig](https://ziglang.org) a `cargo install cargo-zigbuild`.

```sh
cross/build-macos.sh                       # aarch64-apple-darwin
cross/build-macos.sh x86_64-apple-darwin   # Intel Mac
```

Z macFUSE se při buildu nic nelinkuje. `fuser` 0.20 si jeho framework MFMount načte až za běhu.

### Release

```sh
cross/release.sh     # dist/: tarbally pro Linux x86_64 a macOS arm64 + SHA256SUMS
```

Verze se číslují jako u systemd: každý release má o jedničku vyšší číslo (1, 2, 3, …). Cargo vyžaduje semver, proto je v `Cargo.toml` `N.0.0`. Tag i název tarballu používají jen `N` (`v3`, `peeptree-3-aarch64-apple-darwin.tar.gz`).

## Licence

MIT, viz [LICENSE](LICENSE).
