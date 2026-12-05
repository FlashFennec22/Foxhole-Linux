//! `foxhole lists`: shows, adds and removes the blocklists in config.toml.
//!
//! This only edits config.toml. The service already downloads every enabled list in it and keeps
//! each one up to date on the same schedule (lists.rs), and a domain that is on several lists is
//! stored and counted once (rules::Matcher), so overlapping lists need no special handling.

use crate::{
    config::{data_dir, Config, ListSource},
    lists, rules,
};
use anyhow::{anyhow, bail, Context, Result};
use reqwest::Url;
use std::{
    os::unix::fs::PermissionsExt,
    path::Path,
    time::{Duration, SystemTime},
};
use toml_edit::{value, Array, ArrayOfTables, Document, Item, Table};

/// Prints each list, when it was last downloaded and how many rules it has, then how many domains
/// they block together.
pub fn show() -> Result<()> {
    let path = Config::path();
    let cfg = match std::fs::read_to_string(&path) {
        Ok(text) => toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            println!("{} doesn't exist yet; these are the defaults.\n", path.display());
            Config::default()
        }
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    if cfg.lists.is_empty() {
        println!("No blocklists. Add one with `foxhole lists add <URL>`.");
        return Ok(());
    }
    for l in &cfg.lists {
        println!("{}{}", l.name, if l.enabled { "" } else { " (disabled)" });
        println!("    {}", l.url);
        let cache = lists::cache_path(&l.name);
        let status = match (std::fs::read_to_string(&cache), std::fs::metadata(&cache).and_then(|m| m.modified())) {
            (Ok(text), Ok(modified)) => {
                let age = SystemTime::now().duration_since(modified).unwrap_or_default();
                format!("updated {}, {} rules", ago(age), grouped(rules::parse_list(&text).count()))
            }
            _ => "not downloaded yet".to_owned(),
        };
        println!("    {status}");
    }
    if data_dir().join("lists").is_dir() {
        let blocked = lists::build_matcher(&cfg).len();
        println!("\nBlocking {} domains in all (a domain on several lists counts once).", grouped(blocked));
    }
    Ok(())
}

pub struct Added {
    pub name: String,
    pub rules: usize,
}

/// Downloads `url` to check that it's a list Foxhole can use, then adds it to config.toml.
/// The service downloads it itself, and keeps it up to date, once it (re)starts.
pub fn add(url: &str, name: Option<&str>) -> Result<Added> {
    let path = Config::path();
    let text = read_config(&path)?;
    let cfg = toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
    let source = new_source(&cfg, url, name)?;
    println!("Checking {} ...", source.url);
    let rules = download_check(&source.url)?;
    let edited = add_to_doc(&text, &source)?;
    // A copy left from an earlier list of the same name would otherwise stand in for this one
    // until it's old enough to refresh.
    remove_cache(&source.name)?;
    write_config(&path, &edited)?;
    Ok(Added { name: source.name, rules })
}

/// Removes every list named `target` or with `target` as its URL. Returns the names removed.
pub fn remove(target: &str) -> Result<Vec<String>> {
    let path = Config::path();
    let text = read_config(&path)?;
    let (edited, removed) = remove_from_doc(&text, target)?;
    write_config(&path, &edited)?;
    for l in &removed {
        remove_cache(&l.name)?;
    }
    Ok(removed.into_iter().map(|l| l.name).collect())
}

/// The config.toml to edit: the file, or the defaults if there isn't one yet.
fn read_config(path: &Path) -> Result<String> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Config::default_toml(),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

/// Replaces config.toml in one step, so the service never reads half a file.
fn write_config(path: &Path, text: &str) -> Result<()> {
    let mode = std::fs::metadata(path).map(|m| m.permissions().mode() & 0o777).unwrap_or(0o644);
    let tmp = path.with_extension("toml.tmp");
    let written = std::fs::create_dir_all(path.parent().unwrap_or(Path::new("/")))
        .and_then(|()| std::fs::write(&tmp, text))
        .and_then(|()| std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode)))
        .and_then(|()| std::fs::rename(&tmp, path));
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("writing {}", path.display()));
    }
    Ok(())
}

fn remove_cache(name: &str) -> Result<()> {
    let path = lists::cache_path(name);
    match std::fs::remove_file(&path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(e).with_context(|| format!("removing {}", path.display()))
        }
        _ => Ok(()),
    }
}

/// Fetches the list the way the service will (so with the same checks), and counts the rules
/// Foxhole can use in it.
fn download_check(url: &str) -> Result<usize> {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let text = rt
        .block_on(async {
            let client = reqwest::Client::builder().timeout(Duration::from_secs(120)).build()?;
            lists::fetch(&client, url).await
        })
        .with_context(|| format!("can't use {url}"))?;
    Ok(rules::parse_list(&text).count())
}

/// Checks a list to be added against the ones in `cfg`, and names it if `name` is None.
fn new_source(cfg: &Config, url: &str, name: Option<&str>) -> Result<ListSource> {
    let parsed = Url::parse(url.trim()).map_err(|e| anyhow!("{url:?} isn't a URL ({e})"))?;
    if parsed.scheme() != "https" {
        bail!("only https:// lists can be added, so no one can change a list on its way to you");
    }
    if parsed.host_str().is_none() {
        bail!("{url} has no host name");
    }
    let same = |u: &str| Url::parse(u).is_ok_and(|u| u == parsed);
    if let Some(l) = cfg.lists.iter().find(|l| same(&l.url) || l.mirrors.iter().any(|m| same(m))) {
        bail!("that list is already in use, as '{}'", l.name);
    }
    let name = match name {
        Some(n) => {
            if n.is_empty() || n.len() > 64 || !n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
                bail!("a list name can only have letters, digits, - and _ (up to 64 of them)");
            }
            if name_taken(cfg, n) {
                bail!("there's already a list called '{n}'");
            }
            n.to_owned()
        }
        None => derive_name(cfg, &parsed),
    };
    Ok(ListSource { name, url: parsed.to_string(), mirrors: vec![], enabled: true })
}

/// Lists are cached under their name, so two names that map to the same file would clash.
fn name_taken(cfg: &Config, name: &str) -> bool {
    let path = lists::cache_path(name);
    cfg.lists.iter().any(|l| lists::cache_path(&l.name) == path)
}

/// A name from the URL's file name (`pro.plus.txt` → `pro-plus`), or its host if it has none,
/// with -2, -3... added if that's taken.
fn derive_name(cfg: &Config, url: &Url) -> String {
    let file = url.path_segments().and_then(|mut s| s.rfind(|s| !s.is_empty()));
    let base = match file {
        Some(f) => f.rsplit_once('.').map(|(stem, _)| stem).filter(|s| !s.is_empty()).unwrap_or(f),
        None => url.host_str().unwrap_or_default(),
    };
    let mut slug = String::new();
    for c in base.chars().map(|c| c.to_ascii_lowercase()) {
        if c.is_ascii_alphanumeric() {
            slug.push(c);
        } else if !slug.is_empty() && !slug.ends_with('-') {
            slug.push('-');
        }
    }
    slug.truncate(48);
    let slug = match slug.trim_end_matches('-') {
        "" => "list".to_owned(),
        s => s.to_owned(),
    };
    std::iter::once(slug.clone())
        .chain((2..).map(|i| format!("{slug}-{i}")))
        .find(|n| !name_taken(cfg, n))
        .unwrap()
}

/// `text` with `source` added as a new `[[lists]]` entry. Comments and layout are kept.
fn add_to_doc(text: &str, source: &ListSource) -> Result<String> {
    let mut doc: Document = text.parse().context("parsing config.toml")?;
    lists_mut(&mut doc)?.push(list_table(source));
    let out = doc.to_string();
    let cfg: Config = toml::from_str(&out).context("config.toml after adding the list")?;
    debug_assert!(cfg.lists.iter().any(|l| l.name == source.name));
    Ok(out)
}

/// `text` without the lists named `target` or with `target` as their URL, and those lists.
fn remove_from_doc(text: &str, target: &str) -> Result<(String, Vec<ListSource>)> {
    let cfg: Config = toml::from_str(text).context("parsing config.toml")?;
    let target = target.trim();
    let by_url = Url::parse(target).ok();
    let matches = |l: &ListSource| l.name == target || by_url.as_ref().is_some_and(|u| Url::parse(&l.url).is_ok_and(|v| &v == u));
    let removed: Vec<ListSource> = cfg.lists.iter().filter(|l| matches(l)).cloned().collect();
    if removed.is_empty() {
        let names: Vec<&str> = cfg.lists.iter().map(|l| l.name.as_str()).collect();
        if names.is_empty() {
            bail!("there are no lists to remove");
        }
        bail!("no list called '{target}'; the lists are: {}", names.join(", "));
    }

    let mut doc: Document = text.parse().context("parsing config.toml")?;
    let aot = lists_mut(&mut doc)?;
    // Entries are in the same order as cfg.lists (lists_mut writes out the defaults if needed).
    for (i, _) in cfg.lists.iter().enumerate().filter(|(_, l)| matches(l)).rev() {
        aot.remove(i);
    }
    if aot.is_empty() {
        // With no `lists` key at all, the defaults would come back.
        doc.as_table_mut().insert("lists", value(Array::new()));
    }
    let out = doc.to_string();
    let after: Config = toml::from_str(&out).context("config.toml after removing the list")?;
    if after.lists.len() + removed.len() != cfg.lists.len() {
        bail!("couldn't edit config.toml; edit the [[lists]] entries in it by hand");
    }
    Ok((out, removed))
}

/// The `[[lists]]` entries, as an array of tables we can add to. A config.toml without them uses
/// the default lists, so those are written out first; `lists = [...]` is turned into `[[lists]]`.
fn lists_mut(doc: &mut Document) -> Result<&mut ArrayOfTables> {
    let root = doc.as_table_mut();
    if !root.contains_array_of_tables("lists") {
        let aot = match root.remove("lists") {
            None => {
                let mut aot = ArrayOfTables::new();
                Config::default().lists.iter().for_each(|l| aot.push(list_table(l)));
                aot
            }
            Some(Item::Value(toml_edit::Value::Array(a))) if a.is_empty() => ArrayOfTables::new(),
            Some(item) => item
                .into_array_of_tables()
                .map_err(|_| anyhow!("`lists` in config.toml isn't a list of [[lists]] entries; fix it by hand"))?,
        };
        root.insert("lists", Item::ArrayOfTables(aot));
    }
    Ok(root["lists"].as_array_of_tables_mut().expect("just made sure"))
}

fn list_table(l: &ListSource) -> Table {
    let mut t = Table::new();
    t["name"] = value(l.name.as_str());
    t["url"] = value(l.url.as_str());
    if !l.mirrors.is_empty() {
        t["mirrors"] = value(l.mirrors.iter().map(String::as_str).collect::<Array>());
    }
    if !l.enabled {
        t["enabled"] = value(false);
    }
    t
}

fn ago(d: Duration) -> String {
    let mins = d.as_secs() / 60;
    match mins {
        0 => "just now".to_owned(),
        1..=59 => format!("{mins} min ago"),
        60..=2879 => format!("{} h ago", mins / 60),
        _ => format!("{} days ago", mins / 1440),
    }
}

/// 1234567 → "1,234,567".
fn grouped(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const HAGEZI: &str = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/pro.plus.txt";

    fn parse(text: &str) -> Config {
        toml::from_str(text).unwrap()
    }

    fn names(text: &str) -> Vec<String> {
        parse(text).lists.into_iter().map(|l| l.name).collect()
    }

    fn source(cfg_text: &str, url: &str, name: Option<&str>) -> Result<ListSource> {
        new_source(&parse(cfg_text), url, name)
    }

    #[test]
    fn adds_after_the_default_list_and_keeps_comments() {
        let text = Config::default_toml().unwrap().replace("allow = []", "# my sites\nallow = [\"example.org\"]");
        let src = source(&text, "https://big.oisd.nl/", None).unwrap();
        assert_eq!((src.name.as_str(), src.url.as_str()), ("big-oisd-nl", "https://big.oisd.nl/"));
        let out = add_to_doc(&text, &src).unwrap();
        assert!(out.starts_with("# Foxhole configuration."), "{out}");
        assert!(out.contains("# my sites\nallow = [\"example.org\"]"), "{out}");
        assert_eq!(names(&out), ["hagezi-pro-plus", "big-oisd-nl"]);
        // Right after the existing entry, not after [upstream].
        let new_entry = out.find("big.oisd.nl").unwrap();
        assert!(out.find("[[lists]]").unwrap() < new_entry && new_entry < out.find("[upstream]").unwrap(), "{out}");
        let cfg = parse(&out);
        assert!(cfg.lists[1].enabled && cfg.lists[1].mirrors.is_empty());
        assert_eq!(cfg.lists[0].mirrors.len(), 1, "default list keeps its mirror");
    }

    #[test]
    fn a_config_without_lists_keeps_the_default_list() {
        let text = "update_interval_hours = 12\n";
        let src = source(text, "https://example.com/hosts", None).unwrap();
        let out = add_to_doc(text, &src).unwrap();
        let cfg = parse(&out);
        assert_eq!(cfg.update_interval_hours, 12);
        assert_eq!(names(&out), ["hagezi-pro-plus", "hosts"]);
        assert_eq!(cfg.lists[0].url, Config::default().lists[0].url);
        assert_eq!(cfg.lists[0].mirrors, Config::default().lists[0].mirrors);
    }

    #[test]
    fn inline_lists_are_converted() {
        let text = "lists = [{ name = \"a\", url = \"https://a.example/a.txt\" }]\n";
        let out = add_to_doc(text, &source(text, "https://b.example/b.txt", None).unwrap()).unwrap();
        assert_eq!(names(&out), ["a", "b"]);
        let empty = "lists = []\n";
        let out = add_to_doc(empty, &source(empty, "https://b.example/b.txt", None).unwrap()).unwrap();
        assert_eq!(names(&out), ["b"]);
    }

    #[test]
    fn rejects_duplicates_and_bad_urls() {
        let text = Config::default_toml().unwrap();
        let err = |url: &str, name: Option<&str>| source(&text, url, name).unwrap_err().to_string();
        assert!(err(HAGEZI, None).contains("already in use, as 'hagezi-pro-plus'"));
        // Same URL spelled differently; and the default list's mirror.
        assert!(err(&HAGEZI.replace("cdn.jsdelivr.net", "CDN.jsdelivr.NET"), None).contains("already in use"));
        assert!(err("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.plus.txt", None)
            .contains("already in use"));
        assert!(err("http://example.com/list.txt", None).contains("only https://"));
        assert!(err("example.com/list.txt", None).contains("isn't a URL"));
        assert!(err("https://example.com/l.txt", Some("hagezi-pro-plus")).contains("already a list called"));
        assert!(err("https://example.com/l.txt", Some("has space")).contains("only have letters"));
        assert!(err("https://example.com/l.txt", Some("")).contains("only have letters"));
    }

    #[test]
    fn names_come_from_the_url() {
        let text = Config::default_toml().unwrap();
        let name = |url: &str| source(&text, url, None).unwrap().name;
        assert_eq!(name("https://example.com/lists/Multi.Light.txt"), "multi-light");
        assert_eq!(name("https://example.com/hosts"), "hosts");
        assert_eq!(name("https://example.com/hosts/"), "hosts");
        assert_eq!(name("https://dbl.oisd.nl"), "dbl-oisd-nl");
        assert_eq!(name("https://example.com/.txt"), "txt");
        assert_eq!(name("https://example.com/%E2%9C%93.txt"), "e2-9c-93");
        assert_eq!(name("https://example.com/pro.plus.txt"), "pro-plus");
        assert_eq!(source(&text, "https://example.com/x", Some("Mine_1")).unwrap().name, "Mine_1");

        let taken = "[[lists]]\nname = \"hosts\"\nurl = \"https://a.example/hosts\"\n\
                     [[lists]]\nname = \"hosts-2\"\nurl = \"https://b.example/hosts\"\n";
        assert_eq!(source(taken, "https://c.example/hosts", None).unwrap().name, "hosts-3");
    }

    #[test]
    fn removes_by_name_or_url() {
        let text = Config::default_toml().unwrap();
        let text = add_to_doc(&text, &source(&text, "https://a.example/a.txt", None).unwrap()).unwrap();
        let text = add_to_doc(&text, &source(&text, "https://b.example/b.txt", None).unwrap()).unwrap();
        assert_eq!(names(&text), ["hagezi-pro-plus", "a", "b"]);

        let (out, removed) = remove_from_doc(&text, "a").unwrap();
        assert_eq!(removed[0].name, "a");
        assert_eq!(names(&out), ["hagezi-pro-plus", "b"]);
        assert!(out.starts_with("# Foxhole configuration."));

        let (out, _) = remove_from_doc(&out, "HTTPS://B.example/b.txt").unwrap();
        assert_eq!(names(&out), ["hagezi-pro-plus"]);

        let err = remove_from_doc(&out, "nope").unwrap_err().to_string();
        assert!(err.contains("the lists are: hagezi-pro-plus"), "{err}");
    }

    #[test]
    fn removing_every_list_leaves_none_not_the_defaults() {
        for text in [Config::default_toml().unwrap(), "update_interval_hours = 24\n".to_owned()] {
            let (out, removed) = remove_from_doc(&text, "hagezi-pro-plus").unwrap();
            assert_eq!(removed.len(), 1);
            assert!(parse(&out).lists.is_empty(), "{out}");
            assert!(remove_from_doc(&out, "x").unwrap_err().to_string().contains("no lists"));
            // And adding to that works.
            let out = add_to_doc(&out, &source(&out, HAGEZI, None).unwrap()).unwrap();
            assert_eq!(names(&out), ["pro-plus"]);
        }
    }

    #[test]
    fn overlapping_lists_count_each_domain_once() {
        let mut m = rules::Matcher::default();
        m.add_list("||ads.example^\n||track.example^\n");
        m.add_list("0.0.0.0 ads.example\n0.0.0.0 track.example\nmore.example\n");
        assert_eq!(m.len(), 3);
        assert!(m.is_blocked("x.ads.example") && m.is_blocked("more.example"));
    }

    #[test]
    fn formatting() {
        assert_eq!(grouped(0), "0");
        assert_eq!(grouped(999), "999");
        assert_eq!(grouped(1000), "1,000");
        assert_eq!(grouped(1234567), "1,234,567");
        assert_eq!(ago(Duration::from_secs(30)), "just now");
        assert_eq!(ago(Duration::from_secs(5 * 60)), "5 min ago");
        assert_eq!(ago(Duration::from_secs(3 * 3600)), "3 h ago");
        assert_eq!(ago(Duration::from_secs(3 * 86400)), "3 days ago");
    }
}
