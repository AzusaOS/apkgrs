//! Turn a squashfs image into a signed `.apkg` package (`apkg-convert`).
//!
//! The image file name carries the package identity:
//! `category.name.subcat.version….os.arch.squashfs`. The output is
//! `<out>/<category>/<name>/<subcat>/<full name>-<hash7>.apkg`, where
//! `hash7` is the start of the hex sha256 of the package header.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use fstool::block::BlockDevice;

use crate::base64;
use crate::error::{Error, Result};
use crate::json::write_str;
use crate::package::FileKind;
use crate::pkgfile::HEADER_LEN;
use crate::sig::{self, SIGNATURE_SIZE};
use crate::sign::{self, Signer};
use crate::squash::{Image, ProvidedPath};

/// Metadata larger than this is refused.
pub const MAX_META: usize = 1024 * 1024;

/// Parts of a package file name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageName {
    pub category: String,
    pub name: String,
    pub subcat: String,
    pub version: Vec<String>,
    pub os: String,
    pub arch: String,
}

impl PackageName {
    /// Parse `cat.name.subcat.version….os.arch` (at least five parts).
    pub fn parse(full: &str) -> Result<PackageName> {
        let p: Vec<&str> = full.split('.').collect();
        if p.len() < 5 {
            return Err(Error::Invalid(format!(
                "invalid filename format {full:?}: expected at least cat.name.subcat.version.os.arch"
            )));
        }
        let n = p.len();
        Ok(PackageName {
            category: p[0].into(),
            name: p[1].into(),
            subcat: p[2].into(),
            version: p[3..n - 2].iter().map(|s| s.to_string()).collect(),
            os: p[n - 2].into(),
            arch: p[n - 1].into(),
        })
    }

    /// `cat.name.subcat`
    pub fn base(&self) -> String {
        format!("{}.{}.{}", self.category, self.name, self.subcat)
    }

    /// Every name the package answers to: the base name, then the base name
    /// with each successive version component appended.
    pub fn names(&self) -> Vec<String> {
        let mut cur = self.base();
        let mut v = vec![cur.clone()];
        for part in &self.version {
            cur = format!("{cur}.{part}");
            v.push(cur.clone());
        }
        v
    }
}

/// Outcome of a conversion.
#[derive(Debug)]
pub struct Converted {
    pub path: PathBuf,
    pub full_name: String,
    pub header_hash: [u8; 32],
}

/// Convert `input` (a squashfs image) into a signed package under `out_dir`.
pub fn convert(signer: &dyn Signer, input: &Path, out_dir: &Path) -> Result<Converted> {
    let file_name = input
        .file_name()
        .and_then(|f| f.to_str())
        .ok_or_else(|| Error::Invalid("bad file name".into()))?;
    let full = file_name
        .strip_suffix(".squashfs")
        .unwrap_or(file_name)
        .to_string();
    let pn = PackageName::parse(&full)?;
    crate::log!("preparing {} ...", input.display());

    let mut img = Image::open(input)?;
    let file_size = img.dev.total_size();
    let inodes = img.sq.superblock().inode_count;
    let created = i64::from(img.sq.superblock().mkfs_time);

    // hash table: one sha256 per block, ~1500 blocks, 4 KiB..128 KiB
    let mut block_size: u64 = 4096;
    while file_size / block_size > 1500 && block_size < 131072 {
        block_size <<= 1;
    }
    let mut table = Vec::new();
    let mut blocks = 0u64;
    {
        let mut f = File::open(input)?;
        let mut buf = vec![0u8; block_size as usize];
        loop {
            let mut n = 0;
            while n < buf.len() {
                match f.read(&mut buf[n..])? {
                    0 => break,
                    k => n += k,
                }
            }
            if n == 0 {
                break;
            }
            table.extend_from_slice(&sig::sha256(&buf[..n]));
            blocks += 1;
            if n < buf.len() {
                break;
            }
        }
    }
    let table_hash = sig::sha256(&table);
    let table_hex: String = table_hash.iter().map(|b| format!("{b:02x}")).collect();
    crate::log!("table len = {} bytes ({blocks} blocks)", table.len());

    // .virtual/<module>/<link> → ../../<target>
    let mut virtual_: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    for (pkg, kind) in img.list("/.virtual") {
        if kind != FileKind::Dir {
            continue;
        }
        let mut sub = BTreeMap::new();
        for (sym, _) in img.list(&format!("/.virtual/{pkg}")) {
            if let Ok(t) = img
                .sq
                .read_symlink(&mut img.dev, &format!("/.virtual/{pkg}/{sym}"))
                && let Some(t) = t.strip_prefix("../../")
            {
                crate::log!("provides virtual: {pkg} {sym} → {t}");
                sub.insert(sym, t.to_string());
            }
        }
        if !sub.is_empty() {
            virtual_.insert(pkg, sub);
        }
    }

    let ldso = if pn.subcat == "libs" {
        img.read_file("/.ld.so.cache")?
    } else {
        None
    };
    let provides: BTreeMap<String, String> = img
        .provides(&pn.subcat, &pn.arch)
        .into_iter()
        .map(|(m, p)| {
            let o = match p {
                ProvidedPath::Symlink(t) => {
                    let mut o = String::from("{\"symlink\":");
                    write_str(&mut o, &t);
                    o.push('}');
                    o
                }
                ProvidedPath::File { mode, size } => {
                    let mut o = format!("{{\"mode\":{mode}");
                    if size > 0 {
                        o.push_str(&format!(",\"size\":{size}"));
                    }
                    o.push('}');
                    o
                }
            };
            (m, o)
        })
        .collect();

    // metadata JSON, keys in alphabetical order like published packages
    let mut j = String::from("{");
    let field = |j: &mut String, k: &str, v: &str| {
        if j.len() > 1 {
            j.push(',');
        }
        write_str(j, k);
        j.push(':');
        j.push_str(v);
    };
    let s = |v: &str| {
        let mut o = String::new();
        write_str(&mut o, v);
        o
    };
    field(&mut j, "arch", &s(&pn.arch));
    field(&mut j, "base_name", &s(&pn.name));
    field(&mut j, "block_size", &block_size.to_string());
    field(&mut j, "blocks", &blocks.to_string());
    field(&mut j, "category", &s(&pn.category));
    field(&mut j, "created", &format!("[{created},0]"));
    field(&mut j, "full_name", &s(&full));
    field(&mut j, "hash", &s(&table_hex));
    field(&mut j, "inodes", &inodes.to_string());
    if let Some(l) = &ldso {
        field(&mut j, "ld.so.cache", &s(&base64::encode_std(l)));
    }
    field(&mut j, "name", &s(&pn.base()));
    field(
        &mut j,
        "names",
        &format!(
            "[{}]",
            pn.names()
                .iter()
                .map(|n| s(n))
                .collect::<Vec<_>>()
                .join(",")
        ),
    );
    field(&mut j, "os", &s(&pn.os));
    let prov: Vec<String> = provides
        .iter()
        .map(|(k, v)| format!("{}:{v}", s(k)))
        .collect();
    field(&mut j, "provides", &format!("{{{}}}", prov.join(",")));
    field(&mut j, "size", &file_size.to_string());
    field(&mut j, "subcat", &s(&pn.subcat));
    field(&mut j, "version", &s(&pn.version.join(".")));
    if !virtual_.is_empty() {
        let v: Vec<String> = virtual_
            .iter()
            .map(|(k, m)| {
                let inner: Vec<String> = m
                    .iter()
                    .map(|(a, b)| format!("{}:{}", s(a), s(b)))
                    .collect();
                format!("{}:{{{}}}", s(k), inner.join(","))
            })
            .collect();
        field(&mut j, "virtual", &format!("{{{}}}", v.join(",")));
    }
    j.push('}');
    let meta = j.into_bytes();
    if meta.len() > MAX_META {
        return Err(Error::Invalid(
            "metadata too long, should be below 1MB".into(),
        ));
    }
    crate::log!(
        "provides {} files, metadata {} bytes",
        provides.len(),
        meta.len()
    );

    // layout: header | meta | table | signature (padded to 512) | squashfs
    let sign_offset = HEADER_LEN + meta.len() + table.len();
    let mut padding = 512 - (sign_offset % 512);
    if padding < SIGNATURE_SIZE {
        padding += 512;
    }
    let data_offset = sign_offset + padding;

    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(b"APKG");
    header.extend_from_slice(&1u32.to_be_bytes());
    header.extend_from_slice(&0u64.to_be_bytes());
    header.extend_from_slice(&(created as u64).to_be_bytes());
    header.extend_from_slice(&0u64.to_be_bytes());
    header.extend_from_slice(&(HEADER_LEN as u32).to_be_bytes());
    header.extend_from_slice(&(meta.len() as u32).to_be_bytes());
    header.extend_from_slice(&sig::sha256(&meta));
    header.extend_from_slice(&((HEADER_LEN + meta.len()) as u32).to_be_bytes());
    header.extend_from_slice(&(table.len() as u32).to_be_bytes());
    header.extend_from_slice(&table_hash);
    header.extend_from_slice(&(sign_offset as u32).to_be_bytes());
    header.extend_from_slice(&(data_offset as u32).to_be_bytes());
    header.extend_from_slice(&(block_size as u32).to_be_bytes());
    debug_assert_eq!(header.len(), HEADER_LEN);

    let blob = sign::signature_blob(signer, &header)?;
    let mut sigbuf = vec![0u8; padding];
    sigbuf[..blob.len()].copy_from_slice(&blob);
    let header_hash = sig::sha256(&header);
    let hex: String = header_hash.iter().map(|b| format!("{b:02x}")).collect();

    let out = out_dir
        .join(&pn.category)
        .join(&pn.name)
        .join(&pn.subcat)
        .join(format!("{full}-{}.apkg", &hex[..7]));
    crate::log!("out filename = {}", out.display());
    if let Some(d) = out.parent() {
        std::fs::create_dir_all(d)?;
    }
    let tmp = out.with_extension("apkg.tmp");
    {
        let mut o = std::io::BufWriter::new(File::create(&tmp)?);
        o.write_all(&header)?;
        o.write_all(&meta)?;
        o.write_all(&table)?;
        o.write_all(&sigbuf)?;
        std::io::copy(&mut File::open(input)?, &mut o)?;
        o.flush()?;
    }
    std::fs::rename(&tmp, &out)?;
    Ok(Converted {
        path: out,
        full_name: full,
        header_hash,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_names() {
        let p = PackageName::parse("core.foobar.libs.1.2.3.linux.amd64").unwrap();
        assert_eq!(
            (p.category.as_str(), p.name.as_str(), p.subcat.as_str()),
            ("core", "foobar", "libs")
        );
        assert_eq!(p.version, ["1", "2", "3"]);
        assert_eq!((p.os.as_str(), p.arch.as_str()), ("linux", "amd64"));
        assert_eq!(
            p.names(),
            [
                "core.foobar.libs",
                "core.foobar.libs.1",
                "core.foobar.libs.1.2",
                "core.foobar.libs.1.2.3"
            ]
        );
        let p = PackageName::parse("azusa.apkg.core.linux.amd64").unwrap();
        assert!(p.version.is_empty());
        for bad in ["a.b.c.d", "a.b.c", "noperiods"] {
            assert!(PackageName::parse(bad).is_err());
        }
    }

    #[test]
    fn provides_lists_files_and_symlinks() {
        use fstool::fs::FileSource;
        use fstool::fs::squashfs::{EntryMeta, FormatOpts, Squashfs};
        let dir = std::env::temp_dir().join(format!("apkg-convert-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let img = dir.join("dev-lang.python.core.3.12.8.linux.amd64.squashfs");
        {
            let mut dev = fstool::block::FileBackend::create(&img, 1 << 20).unwrap();
            let mut sq = Squashfs::format(&mut dev, &FormatOpts::default()).unwrap();
            let m = EntryMeta {
                mode: 0o755,
                ..EntryMeta::default()
            };
            sq.create_dir(&mut dev, "/bin", m, Vec::new()).unwrap();
            let body = b"\x7fELF python".to_vec();
            let src = FileSource::Reader {
                len: body.len() as u64,
                reader: Box::new(std::io::Cursor::new(body)),
            };
            sq.create_file(&mut dev, "/bin/python3.12", src, m, Vec::new())
                .unwrap();
            let l = EntryMeta {
                mode: 0o777,
                ..EntryMeta::default()
            };
            sq.create_symlink(&mut dev, "/bin/python3", "python3.12", l, Vec::new())
                .unwrap();
            // a target with a `/` is left out
            sq.create_symlink(&mut dev, "/bin/env", "/usr/bin/env", l, Vec::new())
                .unwrap();
            sq.flush(&mut dev).unwrap();
        }
        let signer = crate::sign::SeedKey::from_seed([7; 32], "test");
        let out = convert(&signer, &img, &dir.join("out")).unwrap();
        let raw = std::fs::read(&out.path).unwrap();
        let h = crate::pkgfile::Header::parse(&raw[..124]).unwrap();
        let meta = &raw[h.meta_offset as usize..(h.meta_offset + h.meta_len) as usize];
        use crate::json::Value;
        let meta = Value::parse(meta).unwrap();
        let prov = meta.get("provides").unwrap();
        assert_eq!(
            prov.get("bin/python3.12").map(Value::to_json).as_deref(),
            Some("{\"mode\":493,\"size\":11}")
        );
        assert_eq!(
            prov.get("bin/python3").map(Value::to_json).as_deref(),
            Some("{\"symlink\":\"python3.12\"}")
        );
        assert!(prov.get("bin/env").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
