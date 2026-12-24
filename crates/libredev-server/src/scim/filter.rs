//! RFC 7644 section 3.4.2.2 filtering: a strict-subset parser and its SQL
//! compilation for the `GET /Users` list route.
//!
//! The grammar covers the whole RFC value expression (`and`, `or`, `not`,
//! parentheses, `pr`, and the ten comparison operators), but attribute
//! resolution is a closed set: `userName`, `name.formatted`,
//! `emails.value` (alias `email`), `externalId`, `active`, and `id`.
//! Anything else — sub-attribute selections like
//! `emails[type eq "work"].value`, unknown attributes, URN prefixes —
//! fails with `invalidSyntax` rather than silently widening or narrowing
//! the result set.
//!
//! Compilation never interpolates user text into SQL: the tree yields
//! lane-built fragments and positional `$n` placeholders, and all values
//! are bound parameters.

use uuid::Uuid;

use super::error::ScimError;

/// Attributes the filter grammar can resolve against a directory row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FilterAttr {
    /// `users.username`, compared case-insensitively (`caseExact: false`).
    UserName,
    /// `users.email` via the `emails.value` path or the `email` alias.
    Email,
    /// `users.name` via `name.formatted`.
    NameFormatted,
    /// `scim_user_links.external_id`, compared exactly (`caseExact: true`).
    ExternalId,
    /// The rendered `active` boolean (`status <> 'suspended'`).
    Active,
    /// `users.id`, the SCIM resource id.
    Id,
}

/// Comparison operators from RFC 7644 section 3.4.2.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CompareOp {
    Eq,
    NotEq,
    Co,
    Sw,
    Ew,
    Gt,
    Ge,
    Lt,
    Le,
    Pr,
}

impl CompareOp {
    fn parse(word: &str) -> Option<Self> {
        Some(match word.to_ascii_lowercase().as_str() {
            "eq" => Self::Eq,
            "ne" => Self::NotEq,
            "co" => Self::Co,
            "sw" => Self::Sw,
            "ew" => Self::Ew,
            "gt" => Self::Gt,
            "ge" => Self::Ge,
            "lt" => Self::Lt,
            "le" => Self::Le,
            "pr" => Self::Pr,
            _ => return None,
        })
    }
}

/// A parsed filter expression tree.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum FilterExpr {
    And(Box<FilterExpr>, Box<FilterExpr>),
    Or(Box<FilterExpr>, Box<FilterExpr>),
    Not(Box<FilterExpr>),
    Compare {
        attribute: FilterAttr,
        operator: CompareOp,
        value: FilterValue,
    },
    Present(FilterAttr),
}

/// A comparison operand.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum FilterValue {
    Text(String),
    Number(f64),
    Bool(bool),
    Null,
}

/// Parse a filter string into the expression tree.
///
/// # Errors
///
/// Returns `invalidSyntax` for any deviation from the grammar or an
/// unresolvable attribute path.
pub(crate) fn parse_filter(input: &str) -> Result<FilterExpr, ScimError> {
    let tokens = tokenize(input)?;
    let mut parser = Parser {
        tokens,
        position: 0,
    };
    let expr = parser.parse_or()?;
    if parser.peek().is_some() {
        return Err(ScimError::invalid_syntax(
            "filter has trailing unparsed input",
        ));
    }
    Ok(expr)
}

/// A bind parameter for the compiled filter.
pub(crate) enum Bind {
    Text(String),
    Uuid(Uuid),
    Bool(bool),
}

impl FilterExpr {
    /// Compile the tree into a SQL predicate (no surrounding parentheses
    /// unless a child needed them). Binds are appended to `binds` and the
    /// placeholder counter advances to match the caller's statement.
    ///
    /// # Errors
    ///
    /// `invalidSyntax` when an operand cannot map onto SQL (for example a
    /// non-boolean value compared against `active`).
    pub(crate) fn compile(
        &self,
        binds: &mut Vec<Bind>,
        next_index: &mut usize,
    ) -> Result<String, ScimError> {
        match self {
            Self::And(left, right) => Ok(format!(
                "({} AND {})",
                left.compile(binds, next_index)?,
                right.compile(binds, next_index)?
            )),
            Self::Or(left, right) => Ok(format!(
                "({} OR {})",
                left.compile(binds, next_index)?,
                right.compile(binds, next_index)?
            )),
            Self::Not(inner) => Ok(format!("NOT ({})", inner.compile(binds, next_index)?)),
            Self::Present(attribute) => Ok(format!("{} IS NOT NULL", column(*attribute))),
            Self::Compare {
                attribute,
                operator,
                value,
            } => compile_compare(*attribute, *operator, value, binds, next_index),
        }
    }
}

/// The column expression an attribute resolves to (all case-folded
/// comparisons happen SQL-side, matching the schema's unique indexes).
fn column(attribute: FilterAttr) -> &'static str {
    match attribute {
        FilterAttr::UserName => "lower(u.username)",
        FilterAttr::Email => "lower(u.email)",
        FilterAttr::NameFormatted => "lower(u.name)",
        FilterAttr::ExternalId => "s.external_id",
        FilterAttr::Id => "u.id",
        FilterAttr::Active => "(u.status::text <> 'suspended')",
    }
}

fn compile_compare(
    attribute: FilterAttr,
    operator: CompareOp,
    value: &FilterValue,
    binds: &mut Vec<Bind>,
    next_index: &mut usize,
) -> Result<String, ScimError> {
    if operator == CompareOp::Pr {
        return Ok(format!("{} IS NOT NULL", column(attribute)));
    }
    // The rendered `active` boolean only orders as true/false.
    if attribute == FilterAttr::Active {
        if !matches!(operator, CompareOp::Eq | CompareOp::NotEq) {
            return Err(ScimError::invalid_syntax(
                "the 'active' attribute supports only 'eq' and 'ne'",
            ));
        }
        let FilterValue::Bool(active) = value else {
            return Err(ScimError::invalid_syntax(
                "the 'active' attribute compares against true or false",
            ));
        };
        let index = take_index(next_index);
        binds.push(Bind::Bool(*active));
        let operator = if operator == CompareOp::Eq { "=" } else { "<>" };
        return Ok(format!(
            "(u.status::text <> 'suspended') {operator} ${index}"
        ));
    }
    if attribute == FilterAttr::Id {
        if !matches!(operator, CompareOp::Eq | CompareOp::NotEq) {
            return Err(ScimError::invalid_syntax(
                "the 'id' attribute supports only 'eq' and 'ne'",
            ));
        }
        let FilterValue::Text(id) = value else {
            return Err(ScimError::invalid_syntax(
                "the 'id' attribute compares against a string",
            ));
        };
        let operator = operator == CompareOp::Eq;
        let Ok(id) = Uuid::parse_str(id) else {
            // An id that cannot name a resource filters to nothing (or,
            // negated, to everything) rather than erroring: the caller
            // asked for a specific resource id.
            return Ok(if operator { "false" } else { "true" }.to_owned());
        };
        let index = take_index(next_index);
        binds.push(Bind::Uuid(id));
        let operator = if operator { "=" } else { "<>" };
        return Ok(format!("u.id {operator} ${index}"));
    }
    let text = match value {
        FilterValue::Text(text) => text.clone(),
        _ => {
            return Err(ScimError::invalid_syntax(format!(
                "the '{}' attribute compares against a string",
                attribute_name(attribute)
            )));
        }
    };
    let column = column(attribute);
    // Case-insensitive attributes compare folded on both sides; `externalId`
    // is caseExact per the schema document.
    let (column, needle) = match attribute {
        FilterAttr::UserName | FilterAttr::Email | FilterAttr::NameFormatted => {
            (column.to_owned(), text.to_lowercase())
        }
        _ => (column.to_owned(), text),
    };
    let index = take_index(next_index);
    let fragment = match operator {
        CompareOp::Eq => {
            binds.push(Bind::Text(needle));
            format!("{column} = ${index}")
        }
        CompareOp::NotEq => {
            binds.push(Bind::Text(needle));
            format!("{column} <> ${index}")
        }
        CompareOp::Co | CompareOp::Sw | CompareOp::Ew => {
            binds.push(Bind::Text(escape_like(&needle, operator)));
            format!("{column} LIKE ${index}")
        }
        CompareOp::Gt | CompareOp::Ge | CompareOp::Lt | CompareOp::Le => {
            let operator = match operator {
                CompareOp::Gt => ">",
                CompareOp::Ge => ">=",
                CompareOp::Lt => "<",
                _ => "<=",
            };
            binds.push(Bind::Text(needle));
            format!("{column} {operator} ${index}")
        }
        CompareOp::Pr => unreachable!("handled above"),
    };
    Ok(fragment)
}

/// Percent-encode user text for a `LIKE` operand and wrap per operator.
fn escape_like(needle: &str, operator: CompareOp) -> String {
    let escaped = needle
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_");
    match operator {
        CompareOp::Co => format!("%{escaped}%"),
        CompareOp::Sw => format!("{escaped}%"),
        _ => format!("%{escaped}"),
    }
}

fn take_index(next_index: &mut usize) -> usize {
    let index = *next_index;
    *next_index += 1;
    index
}

#[must_use]
pub(crate) fn attribute_name(attribute: FilterAttr) -> &'static str {
    match attribute {
        FilterAttr::UserName => "userName",
        FilterAttr::Email => "emails.value",
        FilterAttr::NameFormatted => "name.formatted",
        FilterAttr::ExternalId => "externalId",
        FilterAttr::Active => "active",
        FilterAttr::Id => "id",
    }
}

// ---------------------------------------------------------------------------
// Tokenizer
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Word(String),
    Text(String),
    Number(f64),
    True,
    False,
    Null,
    Open,
    Close,
}

fn tokenize(input: &str) -> Result<Vec<Token>, ScimError> {
    let mut tokens = Vec::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if ch.is_whitespace() {
            i += 1;
            continue;
        }
        match ch {
            '(' => {
                tokens.push(Token::Open);
                i += 1;
            }
            ')' => {
                tokens.push(Token::Close);
                i += 1;
            }
            '"' => {
                let mut value = String::new();
                i += 1;
                let mut closed = false;
                while i < chars.len() {
                    match chars[i] {
                        '"' if i + 1 < chars.len() && chars[i + 1] == '"' => {
                            // RFC 7644 spells an embedded quote as `""`.
                            value.push('"');
                            i += 2;
                        }
                        '\\' if i + 1 < chars.len() => {
                            i += 1;
                            value.push(chars[i]);
                            i += 1;
                        }
                        '"' => {
                            closed = true;
                            i += 1;
                            break;
                        }
                        other => {
                            value.push(other);
                            i += 1;
                        }
                    }
                }
                if !closed {
                    return Err(ScimError::invalid_syntax(
                        "unterminated quoted string in filter",
                    ));
                }
                tokens.push(Token::Text(value));
            }
            _ if ch.is_ascii_digit() || ch == '-' => {
                let start = i;
                if ch == '-' {
                    i += 1;
                }
                while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == '.') {
                    i += 1;
                }
                let word: String = chars[start..i].iter().collect();
                let number = word
                    .parse::<f64>()
                    .map_err(|_| ScimError::invalid_syntax(format!("invalid number {word:?}")))?;
                tokens.push(Token::Number(number));
            }
            _ => {
                let start = i;
                while i < chars.len()
                    && !chars[i].is_whitespace()
                    && !matches!(chars[i], '(' | ')' | '"')
                {
                    i += 1;
                }
                let word: String = chars[start..i].iter().collect();
                tokens.push(match word.to_ascii_lowercase().as_str() {
                    "true" => Token::True,
                    "false" => Token::False,
                    "null" => Token::Null,
                    _ => Token::Word(word),
                });
            }
        }
    }
    Ok(tokens)
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

struct Parser {
    tokens: Vec<Token>,
    position: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.position)
    }

    fn take(&mut self) -> Option<Token> {
        let token = self.tokens.get(self.position).cloned();
        if token.is_some() {
            self.position += 1;
        }
        token
    }

    fn is_word_at(&self, index: usize, word: &str) -> bool {
        matches!(self.tokens.get(index), Some(Token::Word(candidate)) if candidate.eq_ignore_ascii_case(word))
    }

    fn take_keyword(&mut self, word: &str) -> bool {
        if self.is_word_at(self.position, word) {
            self.position += 1;
            return true;
        }
        false
    }

    fn parse_or(&mut self) -> Result<FilterExpr, ScimError> {
        let mut left = self.parse_and()?;
        while self.take_keyword("or") {
            let right = self.parse_and()?;
            left = FilterExpr::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<FilterExpr, ScimError> {
        let mut left = self.parse_not()?;
        while self.take_keyword("and") {
            let right = self.parse_not()?;
            left = FilterExpr::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_not(&mut self) -> Result<FilterExpr, ScimError> {
        if self.take_keyword("not") {
            return Ok(FilterExpr::Not(Box::new(self.parse_not()?)));
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Result<FilterExpr, ScimError> {
        match self.take() {
            Some(Token::Open) => {
                let inner = self.parse_or()?;
                if self.take() != Some(Token::Close) {
                    return Err(ScimError::invalid_syntax(
                        "unbalanced parentheses in filter",
                    ));
                }
                Ok(inner)
            }
            Some(Token::Word(path)) => self.parse_attribute_expression(&path),
            Some(other) => Err(ScimError::invalid_syntax(format!(
                "unexpected token {:?} in filter",
                token_hint(&other)
            ))),
            None => Err(ScimError::invalid_syntax("filter expression is empty")),
        }
    }

    fn parse_attribute_expression(&mut self, path: &str) -> Result<FilterExpr, ScimError> {
        // Reject sub-attribute selections and URN prefixes with a clear
        // syntax error instead of guessing an attribute.
        if path.contains('[') || path.contains(':') || path.contains(']') {
            return Err(ScimError::invalid_syntax(format!(
                "attribute path {path:?} is not supported by this directory"
            )));
        }
        let Some(attribute) = resolve_attribute(path) else {
            return Err(ScimError::invalid_syntax(format!(
                "unknown filter attribute {path:?}"
            )));
        };
        // `pr` may stand alone; every other operator needs an operand.
        if let Some(next) = self.peek() {
            if matches!(next, Token::Word(word) if word.eq_ignore_ascii_case("pr"))
                && !matches!(
                    self.tokens.get(self.position + 1),
                    Some(
                        Token::Text(_)
                            | Token::Number(_)
                            | Token::True
                            | Token::False
                            | Token::Null
                    )
                )
            {
                self.take();
                return Ok(FilterExpr::Present(attribute));
            }
        }
        let operator = match self.take() {
            Some(Token::Word(word)) => CompareOp::parse(&word).ok_or_else(|| {
                ScimError::invalid_syntax(format!("unknown filter operator {word:?}"))
            })?,
            Some(other) => {
                return Err(ScimError::invalid_syntax(format!(
                    "expected a comparison operator, found {:?}",
                    token_hint(&other)
                )));
            }
            None => {
                return Err(ScimError::invalid_syntax(format!(
                    "attribute {path:?} needs a comparison operator or 'pr'"
                )));
            }
        };
        let value = match self.take() {
            Some(Token::Text(text)) => FilterValue::Text(text),
            Some(Token::Number(number)) => FilterValue::Number(number),
            Some(Token::True) => FilterValue::Bool(true),
            Some(Token::False) => FilterValue::Bool(false),
            Some(Token::Null) => FilterValue::Null,
            Some(other) => {
                return Err(ScimError::invalid_syntax(format!(
                    "expected a comparison value, found {:?}",
                    token_hint(&other)
                )));
            }
            None => {
                return Err(ScimError::invalid_syntax(
                    "filter ends before a comparison value",
                ));
            }
        };
        Ok(FilterExpr::Compare {
            attribute,
            operator,
            value,
        })
    }
}

fn token_hint(token: &Token) -> String {
    match token {
        Token::Word(word) => word.clone(),
        Token::Text(text) => format!("\"{text}\""),
        Token::Number(number) => number.to_string(),
        Token::True => "true".to_owned(),
        Token::False => "false".to_owned(),
        Token::Null => "null".to_owned(),
        Token::Open => "(".to_owned(),
        Token::Close => ")".to_owned(),
    }
}

fn resolve_attribute(path: &str) -> Option<FilterAttr> {
    Some(match path.to_ascii_lowercase().as_str() {
        "username" => FilterAttr::UserName,
        "email" | "emails.value" => FilterAttr::Email,
        "name.formatted" => FilterAttr::NameFormatted,
        "externalid" => FilterAttr::ExternalId,
        "active" => FilterAttr::Active,
        "id" => FilterAttr::Id,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn parse(input: &str) -> FilterExpr {
        parse_filter(input).expect("filter parses")
    }

    fn compile(input: &str) -> (String, Vec<Bind>) {
        let expr = parse(input);
        let mut binds = Vec::new();
        let mut index = 1;
        let sql = expr.compile(&mut binds, &mut index).expect("compiles");
        (sql, binds)
    }

    #[test]
    fn eq_on_username_folds_case_on_both_sides() {
        let (sql, binds) = compile(r#"userName eq "Alice""#);
        assert_eq!(sql, "lower(u.username) = $1");
        assert_eq!(binds.len(), 1);
    }

    #[test]
    fn external_id_is_case_exact() {
        let (sql, _) = compile(r#"externalId eq "Okta-42""#);
        assert_eq!(sql, "s.external_id = $1");
    }

    #[test]
    fn active_compares_against_the_rendered_boolean() {
        let (sql, _) = compile("active eq true");
        assert_eq!(sql, "(u.status::text <> 'suspended') = $1");
    }

    #[test]
    fn logical_composition_and_precedence() {
        let expr = parse(r#"userName sw "ali" and (externalId pr or active eq false)"#);
        assert!(matches!(expr, FilterExpr::And(_, _)));
        let (sql, binds) = compile(r#"userName sw "ali" and (externalId pr or active eq false)"#);
        assert_eq!(
            sql,
            r#"(lower(u.username) LIKE $1 AND (s.external_id IS NOT NULL OR (u.status::text <> 'suspended') = $2))"#
        );
        assert_eq!(binds.len(), 2);
    }

    #[test]
    fn not_and_nested_or() {
        let (sql, _) = compile(r#"not (userName eq "a" or emails.value eq "b")"#);
        assert_eq!(sql, "NOT ((lower(u.username) = $1 OR lower(u.email) = $2))");
    }

    #[test]
    fn like_wildcards_in_values_are_escaped() {
        let (sql, binds) = compile(r#"userName co "50%""#);
        assert_eq!(sql, "lower(u.username) LIKE $1");
        assert!(matches!(&binds[0], Bind::Text(value) if value == "%50\\%%"));
    }

    #[test]
    fn id_filter_with_non_uuid_compiles_to_nothing() {
        let (sql, binds) = compile(r#"id eq "not-a-uuid""#);
        assert!(binds.is_empty());
        assert_eq!(sql, "false");
        let (sql, binds) = compile(r#"id ne "not-a-uuid""#);
        assert!(binds.is_empty());
        assert_eq!(sql, "true");
    }

    #[test]
    fn unknown_attributes_and_paths_are_invalid_syntax() {
        for filter in [
            r#"title eq "admin""#,
            r#"emails[type eq "work"].value eq "x""#,
            r#"urn:ietf:params:scim:schemas:core:2.0:User:userName eq "x""#,
            r#"name.givenName eq "Ada""#,
        ] {
            let error = parse_filter(filter).expect_err("must reject");
            assert_eq!(error.status, 400, "{filter}");
            assert_eq!(error.body()["scimType"], json!("invalidSyntax"), "{filter}");
        }
    }

    #[test]
    fn malformed_filters_are_invalid_syntax() {
        for filter in [
            "",
            "userName eq",
            r#"userName eq "unterminated"#,
            "userName blorp \"x\"",
            "(userName eq \"x\"",
            "userName eq \"x\" bogus",
            "and active eq true",
        ] {
            let error = parse_filter(filter).expect_err("must reject");
            assert_eq!(error.status, 400, "{filter:?}");
        }
    }

    #[test]
    fn quoted_strings_honor_escapes() {
        let expr = parse_filter(r#"userName eq "say ""hi\"""#).expect("parses");
        match expr {
            FilterExpr::Compare {
                value: FilterValue::Text(text),
                ..
            } => assert_eq!(text, "say \"hi\""),
            other => panic!("unexpected {other:?}"),
        }
    }
}
