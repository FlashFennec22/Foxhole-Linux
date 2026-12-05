use crate::{config::{data_dir, Config}, rules::{self, Matcher}};
use anyhow::{anyhow, bail, Result};
use std::{path::PathBuf, time::Duration};
use tracing::{info, warn};

fn lists_dir() -> PathBuf {
    data_dir().join("lists")
}

pub fn cache_path(name: &str) -> PathBuf {
    let safe: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).collect();
    lists_dir().join(format!("{safe}.txt"))
}

/// Build a matcher from the cached list files plus the user's custom allow/block entries.
pub fn build_matcher(cfg: &Config) -> Matcher {
    let mut m = Matcher::default();
    for l in cfg.lists.iter().filter(|l| l.enabled) {
        match std::fs::read_to_string(cache_path(&l.name)) {
            Ok(text) => m.add_list(&text),
            Err(_) => info!(list = %l.name, "no cached copy yet"),
        }
    }
    for d in &cfg.block { m.block_domain(d); }
    for d in &cfg.allow { m.allow_domain(d); }
    m
}

pub struct Outcome {
    pub changed: bool,
    pub failed: bool,
}

/// Download any list whose cache is missing or older than the update interval.
pub async fn refresh(cfg: &Config, client: &reqwest::Client) -> Outcome {
    let max_age = Duration::from_secs(cfg.update_interval_hours.max(1) * 3600 * 9 / 10);
    let mut out = Outcome { changed: false, failed: false };
    let _ = tokio::fs::create_dir_all(lists_dir()).await;

    for list in cfg.lists.iter().filter(|l| l.enabled) {
        let path = cache_path(&list.name);
        if let Ok(md) = tokio::fs::metadata(&path).await {
            if md.modified().ok().and_then(|t| t.elapsed().ok()).map_or(false, |age| age < max_age) {
                continue; // fresh enough
            }
        }
        let urls: Vec<&str> = std::iter::once(list.url.as_str()).chain(list.mirrors.iter().map(String::as_str)).collect();
        match download(client, &urls).await {
            Ok(text) => {
                let tmp = path.with_extension("tmp");
                if tokio::fs::write(&tmp, &text).await.is_ok() && tokio::fs::rename(&tmp, &path).await.is_ok() {
                    info!(list = %list.name, bytes = text.len(), "updated blocklist");
                    out.changed = true;
                } else {
                    warn!(list = %list.name, "could not write cache file");
                    out.failed = true;
                }
            }
            Err(e) => {
                warn!(list = %list.name, error = %e, "download failed (keeping cached copy)");
                out.failed = true;
            }
        }
    }
    out
}

async fn download(client: &reqwest::Client, urls: &[&str]) -> Result<String> {
    let mut last = None;
    for u in urls {
        match fetch(client, u).await {
            Ok(t) => return Ok(t),
            Err(e) => { warn!(url = %u, error = %e, "fetch failed"); last = Some(e); }
        }
    }
    Err(last.unwrap_or_else(|| anyhow!("no URLs configured")))
}

/// Downloads one list, failing unless it is one (see `check_list`). `foxhole lists add` uses this
/// too, so a list is only added if the service will accept it.
pub async fn fetch(client: &reqwest::Client, url: &str) -> Result<String> {
    let resp = client.get(url).send().await?.error_for_status()?;
    let content_type = resp.headers().get(reqwest::header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).map(str::to_owned);
    let text = resp.text().await?;
    check_list(content_type.as_deref(), &text)?;
    Ok(text)
}

/// Never replace a good cache with an error page, a captive portal's login page or an empty file.
/// A web page can have a line or two that reads like a domain (`example.com` on a line of its
/// own), so it's turned away even if it would yield a rule or two.
///
/// A list never starts with markup. A `text/html` Content-Type alone isn't enough to turn one away
/// (some servers send it for any file), so that also needs markup somewhere in the body.
fn check_list(content_type: Option<&str>, text: &str) -> Result<()> {
    let body = text.trim_start_matches('\u{feff}').trim_start();
    let html_type = content_type.is_some_and(|t| t.to_ascii_lowercase().contains("html"));
    if body.starts_with('<') || (html_type && body.contains('<')) {
        bail!("it's a web page, not a blocklist (if you added it, use the link to the list file itself, often a .txt)");
    }
    if rules::parse_list(text).next().is_none() {
        bail!("it has no rules Foxhole can use (it reads AdGuard-style ||example.com^, hosts-file and plain-domain lists)");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::check_list;

    const LIST: &str = "! Title: test\n||ads.example^\n0.0.0.0 track.example\n";

    fn web_page(content_type: Option<&str>, text: &str) -> bool {
        check_list(content_type, text).is_err_and(|e| e.to_string().contains("web page"))
    }

    #[test]
    fn accepts_lists() {
        for ct in [None, Some("text/plain; charset=utf-8"), Some("application/octet-stream")] {
            check_list(ct, LIST).unwrap();
        }
        check_list(Some("text/plain"), &format!("\u{feff}{LIST}")).unwrap();
        // Some servers call every file HTML; without markup it's still a list.
        check_list(Some("text/html"), LIST).unwrap();
    }

    #[test]
    fn rejects_web_pages_that_look_like_they_have_rules() {
        let page = "<!DOCTYPE html>\n<html><body>\nexample.com\n</body></html>\n";
        for ct in [None, Some("text/plain"), Some("text/html; charset=utf-8")] {
            assert!(web_page(ct, page), "{ct:?}");
        }
        assert!(web_page(None, &format!("\u{feff}\n  {page}")));
        assert!(web_page(Some("TEXT/HTML"), "example.com\n<p>Sign in to the Wi-Fi</p>\n"));
        assert!(web_page(Some("application/xhtml+xml"), "example.com\n<br/>\n"));
    }

    #[test]
    fn rejects_files_without_rules() {
        for text in ["", "\n\n", "! only a comment\n", "{\"error\": \"not found\"}"] {
            let e = check_list(Some("text/plain"), text).unwrap_err().to_string();
            assert!(e.contains("no rules"), "{text:?}: {e}");
        }
    }
}
