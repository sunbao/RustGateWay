//! A closed set of original values avoids backing up an application's secrets.
use super::{PROVIDER, Recipe, RecipeError, RecipeError::Conflict};
use toml_edit::{DocumentMut, Item, Table, value};

const SELECTOR: &str = "model_provider";
const PROVIDERS: &str = "model_providers";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Original {
    NoFile,
    Default,
    OpenAi,
}

// A random public ownership marker on the one table we create. It is not
// a credential or a machine identifier. Never take a same-named table over.
fn marker(owner: u128) -> String {
    format!(" # RustGateway {owner:032x}")
}

// Only compare the literal loopback endpoint produced by this recipe.
// Equivalent decimal ports prevent cleanup but never establish ownership.
fn gateway_address(url: &str, port: u16) -> bool {
    let Some((scheme, rest)) = url.trim().split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    match authority.split_once(':') {
        None => authority == "127.0.0.1" && port == 443,
        Some(("127.0.0.1", digits)) => {
            digits.bytes().all(|b| b.is_ascii_digit()) && digits.parse::<u16>() == Ok(port)
        }
        _ => false,
    }
}

pub(super) fn owns(
    recipe: &Recipe,
    current: Option<&str>,
    owner: u128,
) -> Result<bool, RecipeError> {
    let Some(config) = current else {
        return Ok(false);
    };
    let doc = config.parse::<DocumentMut>().map_err(|_| Conflict)?;
    let entry = doc
        .get(PROVIDERS)
        .and_then(|providers| providers.get(PROVIDER));
    // A dangling selector can be the last surviving part of our edit.
    // Keep the undo record without claiming a user's replacement table.
    let selected = doc.get(SELECTOR).and_then(Item::as_str) == Some(PROVIDER);
    if selected && !entry.is_some_and(Item::is_table_like) {
        return Err(Conflict);
    }
    let Some(entry) = entry else {
        return Ok(false);
    };
    let owned = entry
        .as_table()
        .and_then(|t| t.decor().suffix())
        .and_then(|s| s.as_str())
        == Some(marker(owner).as_str());
    if selected
        && !owned
        && entry
            .get("base_url")
            .and_then(Item::as_str)
            .is_none_or(|url| url.trim().is_empty())
    {
        return Err(Conflict);
    }
    // An editor may remove comments but leave the route active. Neither
    // overwrite this table nor discard the last authenticated undo record.
    if !owned
        && entry
            .get("base_url")
            .and_then(Item::as_str)
            .is_some_and(|url| gateway_address(url, recipe.port()))
    {
        return Err(Conflict);
    }
    Ok(owned)
}

fn provider(recipe: &Recipe) -> Table {
    let mut entry = Table::new();
    entry["name"] = value("RustGateway");
    entry["base_url"] = value(format!("https://127.0.0.1:{}/v1", recipe.port()));
    entry["wire_api"] = value("responses");
    entry["requires_openai_auth"] = value(true);
    entry
}

fn matches_key(item: &Item, expected: &Item) -> bool {
    item.as_str().is_some_and(|s| Some(s) == expected.as_str())
        || item
            .as_bool()
            .is_some_and(|b| Some(b) == expected.as_bool())
}

fn replace_string(item: &mut Item, name: &str) {
    let mut replacement = value(name);
    if let Some(old) = item.as_value() {
        *replacement.as_value_mut().unwrap().decor_mut() = old.decor().clone();
    }
    *item = replacement;
}

fn render(doc: DocumentMut, current: &str) -> Result<String, RecipeError> {
    // toml_edit normalizes CRLF to LF and appends a line terminator.
    let mut edited = doc.to_string();
    if !current.is_empty() && !current.ends_with('\n') && edited.ends_with('\n') {
        edited.pop();
    }
    if current.contains("\r\n") {
        if current.matches("\r\n").count() != current.matches('\n').count() {
            return Err(Conflict);
        }
        edited = edited.replace('\n', "\r\n");
    }
    Ok(edited)
}

pub(super) fn install(
    recipe: &Recipe,
    current: Option<&str>,
    original: Option<Original>,
    owner: u128,
) -> Result<(Original, String), RecipeError> {
    let mut doc = current
        .unwrap_or_default()
        .parse::<DocumentMut>()
        .map_err(|_| Conflict)?;
    if ["profile", "profiles", "openai_base_url"]
        .iter()
        .any(|k| doc.contains_key(k))
        || doc
            .get("model")
            .is_some_and(|m| m.as_str().is_none_or(|s| s.trim().is_empty()))
    {
        return Err(Conflict);
    }
    let before = match doc.get(SELECTOR) {
        None if current.is_none() => Original::NoFile,
        None => Original::Default,
        Some(item) if item.as_str() == Some("openai") => Original::OpenAi,
        Some(item) if item.as_str() == Some(PROVIDER) => original.ok_or(Conflict)?,
        Some(_) => return Err(Conflict),
    };
    if !doc.contains_key(PROVIDERS) {
        let mut table = Table::new();
        table.set_implicit(true);
        doc[PROVIDERS] = Item::Table(table);
    }
    let providers = doc[PROVIDERS].as_table_mut().ok_or(Conflict)?;
    if providers.is_dotted()
        || providers.contains_key("openai")
        || providers.iter().any(|(_, item)| !item.is_table())
    {
        return Err(Conflict);
    }
    let mut expected = provider(recipe);
    expected.decor_mut().set_suffix(marker(owner));
    if let Some(existing) = providers.get_mut(PROVIDER) {
        let table = existing.as_table_mut().ok_or(Conflict)?;
        if original.is_none()
            || table.len() != expected.len()
            || !table.get("base_url").is_some_and(Item::is_str)
            || expected
                .iter()
                .any(|(k, v)| k != "base_url" && !table.get(k).is_some_and(|i| matches_key(i, v)))
        {
            return Err(Conflict);
        }
        if !matches_key(&table["base_url"], &expected["base_url"]) {
            replace_string(
                &mut table["base_url"],
                expected["base_url"].as_str().ok_or(Conflict)?,
            );
        }
    } else {
        providers[PROVIDER] = Item::Table(expected);
    }
    if doc.get(SELECTOR).and_then(Item::as_str) != Some(PROVIDER) {
        replace_string(&mut doc[SELECTOR], PROVIDER);
    }
    Ok((before, render(doc, current.unwrap_or_default())?))
}

pub(super) fn restore(
    recipe: &Recipe,
    before: Original,
    current: &str,
) -> Result<String, RecipeError> {
    let mut doc = current.parse::<DocumentMut>().map_err(|_| Conflict)?;
    if doc.get(SELECTOR).and_then(Item::as_str) == Some(PROVIDER) {
        if before == Original::OpenAi {
            replace_string(&mut doc[SELECTOR], "openai");
        } else {
            doc.remove(SELECTOR);
        }
    }
    if let Some(providers) = doc.get_mut(PROVIDERS) {
        let providers = providers.as_table_mut().ok_or(Conflict)?;
        if let Some(entry) = providers.get_mut(PROVIDER) {
            let table = entry.as_table_mut().ok_or(Conflict)?;
            for (k, v) in provider(recipe).iter() {
                if table.get(k).is_some_and(|item| matches_key(item, v)) {
                    table.remove(k);
                }
            }
            if table.is_empty() {
                providers.remove(PROVIDER);
            } else {
                table.decor_mut().set_suffix("");
            }
        }
    }
    render(doc, current)
}
