//! Permission schema language: parser, model and validator (spec §6.2; M2 contract §8.7).
//!
//! ```text
//! schema    := type_name "{" relation* computed* permission* role_map? "}"
//! relation  := "relation" name ("|" name)* ":" subject_type ("|" subject_type)*
//! computed  := "computed" name                         -- core types only
//! permission:= "permission" name "=" term ("+" term)*  -- union only
//! term      := name | "parent->" name | relation "->" name
//! role_map  := "roles" "{" (Role ":" relation*)* "}"
//! subject_type := "user" | "group#member" | "link" | type_name | type_name "#" name
//! ```
//!
//! `--` starts a comment. Intersection (`&`) and exclusion (`-`) are recognised only to be
//! rejected. [`validate`] checks a complete set of types: every name resolves; permissions of one
//! type form no cycle; `parent->p` needs `p` on every type that can be the parent; arrow chains
//! have at most [`MAX_ARROW_HOPS`] hops; the required permissions exist; each share role includes
//! everything the role below it grants; and `link` subjects never get `manager` or `owner`.

use cs_common::error::{Error, ErrorCode, FieldError};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// `errors[].code` for every schema validation failure.
pub const SCHEMA_INVALID: &str = "schema_invalid";
/// Maximum arrow hops in one chain.
pub const MAX_ARROW_HOPS: usize = 8;
/// Maximum schema source size in bytes.
pub const MAX_SCHEMA_SOURCE: usize = 32 * 1024;
/// Permissions every shareable type must define (§8.7).
pub const REQUIRED_PERMISSIONS: [&str; 9] = [
    "view",
    "view_shares",
    "comment",
    "edit",
    "move",
    "trash",
    "share",
    "manage_inheritance",
    "own",
];
/// Additionally required on containers.
pub const CONTAINER_PERMISSION: &str = "create_child";
/// The only computed relation.
pub const COMPUTED_MEMBER: &str = "member";
/// Relation names that may never have `link` subjects.
pub const LINK_FORBIDDEN_RELATIONS: [&str; 2] = ["manager", "owner"];
/// The tenant core type: not shareable, so it has no role map and no required permission
/// names (its schema defines neither).
pub const CORE_TENANT: &str = "core.tenant";
/// The space core type.
pub const CORE_SPACE: &str = "core.space";

/// A schema validation failure, reported as `invalid_request` with `schema_invalid` and a
/// pointer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaError {
    /// JSON-pointer-like location, e.g. `/types/devfixture.folder/permissions/view`.
    pub pointer: String,
    pub detail: String,
}

impl fmt::Display for SchemaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.pointer, self.detail)
    }
}

impl std::error::Error for SchemaError {}

impl From<SchemaError> for Error {
    fn from(e: SchemaError) -> Error {
        Error::new(ErrorCode::InvalidRequest)
            .with_detail("The permission schema is invalid.")
            .with_field_error(FieldError {
                pointer: e.pointer,
                code: SCHEMA_INVALID.to_owned(),
                detail: e.detail,
            })
    }
}

fn err(pointer: impl Into<String>, detail: impl Into<String>) -> SchemaError {
    SchemaError {
        pointer: pointer.into(),
        detail: detail.into(),
    }
}

/// The five standard share roles, ordered Viewer < … < Owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Role {
    Viewer,
    Commenter,
    Editor,
    Manager,
    Owner,
}

impl Role {
    pub const ALL: [Role; 5] = [
        Role::Viewer,
        Role::Commenter,
        Role::Editor,
        Role::Manager,
        Role::Owner,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Role::Viewer => "Viewer",
            Role::Commenter => "Commenter",
            Role::Editor => "Editor",
            Role::Manager => "Manager",
            Role::Owner => "Owner",
        }
    }

    fn parse(s: &str) -> Option<Role> {
        Role::ALL.into_iter().find(|r| r.as_str() == s)
    }

    /// Parse a role name in any ASCII case (`viewer`, `Viewer`; the API and events use
    /// lower case).
    pub fn parse_any(s: &str) -> Option<Role> {
        Role::ALL
            .into_iter()
            .find(|r| r.as_str().eq_ignore_ascii_case(s))
    }

    /// The lower-case wire name (`viewer` … `owner`).
    pub fn wire(self) -> &'static str {
        match self {
            Role::Viewer => "viewer",
            Role::Commenter => "commenter",
            Role::Editor => "editor",
            Role::Manager => "manager",
            Role::Owner => "owner",
        }
    }
}

/// A permitted subject type of a relation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SubjectType {
    /// `user:<id>` (members and guests).
    User,
    /// `group:<id>#member`.
    GroupMember,
    /// `link:<link_share_id>`.
    Link,
    /// `resource:<id>` of the named type (arrow targets, e.g. `relation tenant: core.tenant`).
    Resource(String),
    /// `resource:<id>#<relation>` subject sets of the named type.
    ResourceSet(String, String),
}

/// One term of a union expression.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Term {
    /// A relation, computed relation or permission of the same type.
    Name(String),
    /// `parent->p`.
    Parent(String),
    /// `relation->p`.
    Arrow(String, String),
}

impl fmt::Display for Term {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Term::Name(n) => f.write_str(n),
            Term::Parent(p) => write!(f, "parent->{p}"),
            Term::Arrow(r, p) => write!(f, "{r}->{p}"),
        }
    }
}

/// A parsed (and, once validated, compiled) permission schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Schema {
    pub type_name: String,
    pub relations: BTreeMap<String, BTreeSet<SubjectType>>,
    pub computed: BTreeSet<String>,
    pub permissions: BTreeMap<String, Vec<Term>>,
    pub roles: BTreeMap<Role, Vec<String>>,
}

impl Schema {
    /// Whether `name` is a relation, computed relation or permission of this type.
    pub fn defines(&self, name: &str) -> bool {
        self.relations.contains_key(name)
            || self.computed.contains(name)
            || self.permissions.contains_key(name)
    }
}

// ---------------------------------------------------------------------------------------------
// Lexer
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Ident(String),
    LBrace,
    RBrace,
    Colon,
    Pipe,
    Eq,
    Plus,
    Arrow,
    Hash,
    /// `&`: intersection (rejected).
    Amp,
    /// `-`: exclusion (rejected).
    Minus,
}

#[derive(Debug, Clone)]
struct Spanned {
    tok: Tok,
    line: usize,
    col: usize,
}

fn lex(src: &str, ptr: &str) -> Result<Vec<Spanned>, SchemaError> {
    let mut out = Vec::new();
    let chars: Vec<char> = src.chars().collect();
    let (mut i, mut line, mut col) = (0usize, 1usize, 1usize);
    while i < chars.len() {
        let c = chars[i];
        let (l, cl) = (line, col);
        let mut adv = 1;
        let tok = match c {
            '\n' => {
                line += 1;
                col = 0;
                None
            }
            c if c.is_whitespace() => None,
            '-' if chars.get(i + 1) == Some(&'-') => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
                continue;
            }
            '-' if chars.get(i + 1) == Some(&'>') => {
                adv = 2;
                Some(Tok::Arrow)
            }
            '-' => Some(Tok::Minus),
            '{' => Some(Tok::LBrace),
            '}' => Some(Tok::RBrace),
            ':' => Some(Tok::Colon),
            '|' => Some(Tok::Pipe),
            '=' => Some(Tok::Eq),
            '+' => Some(Tok::Plus),
            '#' => Some(Tok::Hash),
            '&' => Some(Tok::Amp),
            c if c.is_ascii_alphanumeric() || c == '_' || c == '.' => {
                let start = i;
                while i < chars.len()
                    && (chars[i].is_ascii_alphanumeric() || chars[i] == '_' || chars[i] == '.')
                {
                    i += 1;
                }
                let s: String = chars[start..i].iter().collect();
                col += i - start;
                out.push(Spanned {
                    tok: Tok::Ident(s),
                    line: l,
                    col: cl,
                });
                continue;
            }
            other => {
                return Err(err(
                    ptr,
                    format!("unexpected character {other:?} at {l}:{cl}"),
                ));
            }
        };
        if let Some(tok) = tok {
            out.push(Spanned {
                tok,
                line: l,
                col: cl,
            });
        }
        i += adv;
        col += adv;
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------------------------

struct Parser<'a> {
    toks: Vec<Spanned>,
    pos: usize,
    ptr: &'a str,
}

fn is_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

/// Resource type name syntax (M0 §1 URN type segment).
pub fn is_type_name(s: &str) -> bool {
    s.len() <= 128 && s.split('.').count() >= 2 && s.split('.').all(is_name)
}

impl Parser<'_> {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos).map(|s| &s.tok)
    }

    fn at(&self) -> String {
        match self.toks.get(self.pos) {
            Some(s) => format!("{}:{}", s.line, s.col),
            None => "end of input".to_owned(),
        }
    }

    fn fail<T>(&self, what: &str) -> Result<T, SchemaError> {
        let found = match self.peek() {
            Some(Tok::Amp) | Some(Tok::Minus) => {
                return Err(err(
                    self.ptr,
                    format!(
                        "intersection and exclusion are not supported (union and arrow only) at {}",
                        self.at()
                    ),
                ));
            }
            Some(t) => format!("{t:?}"),
            None => "end of input".to_owned(),
        };
        Err(err(
            self.ptr,
            format!("expected {what} at {}, found {found}", self.at()),
        ))
    }

    fn expect(&mut self, t: Tok, what: &str) -> Result<(), SchemaError> {
        if self.peek() == Some(&t) {
            self.pos += 1;
            Ok(())
        } else {
            self.fail(what)
        }
    }

    fn ident(&mut self, what: &str) -> Result<String, SchemaError> {
        match self.peek() {
            Some(Tok::Ident(s)) => {
                let s = s.clone();
                self.pos += 1;
                Ok(s)
            }
            _ => self.fail(what),
        }
    }

    fn name(&mut self, what: &str) -> Result<String, SchemaError> {
        let at = self.at();
        let s = self.ident(what)?;
        if !is_name(&s) {
            return Err(err(
                self.ptr,
                format!("invalid name {s:?} at {at}: expected ^[a-z][a-z0-9_]{{0,63}}$"),
            ));
        }
        Ok(s)
    }

    fn subject(&mut self) -> Result<SubjectType, SchemaError> {
        let at = self.at();
        let s = self.ident("a subject type")?;
        let rel = if self.peek() == Some(&Tok::Hash) {
            self.pos += 1;
            Some(self.name("a relation after '#'")?)
        } else {
            None
        };
        match (s.as_str(), rel) {
            ("user", None) => Ok(SubjectType::User),
            ("link", None) => Ok(SubjectType::Link),
            ("group", Some(r)) if r == "member" => Ok(SubjectType::GroupMember),
            ("group", _) => Err(err(
                self.ptr,
                format!("group subjects must be group#member at {at}"),
            )),
            ("service", _) => Err(err(
                self.ptr,
                format!("service subjects are reserved and unused in M2 at {at}"),
            )),
            (t, None) if is_type_name(t) => Ok(SubjectType::Resource(t.to_owned())),
            (t, Some(r)) if is_type_name(t) => Ok(SubjectType::ResourceSet(t.to_owned(), r)),
            (t, _) => Err(err(self.ptr, format!("unknown subject type {t:?} at {at}"))),
        }
    }

    fn term(&mut self) -> Result<Term, SchemaError> {
        let at = self.at();
        let first = self.name("a relation or permission name")?;
        if self.peek() == Some(&Tok::Arrow) {
            self.pos += 1;
            let p = self.name("a permission name after '->'")?;
            if self.peek() == Some(&Tok::Arrow) {
                return Err(err(
                    self.ptr,
                    format!("an arrow term has exactly one '->' at {at}"),
                ));
            }
            return Ok(if first == "parent" {
                Term::Parent(p)
            } else {
                Term::Arrow(first, p)
            });
        }
        if first == "parent" {
            return Err(err(self.ptr, format!("'parent' needs '->' at {at}")));
        }
        Ok(Term::Name(first))
    }

    fn schema(&mut self) -> Result<Schema, SchemaError> {
        let at = self.at();
        let type_name = self.ident("a type name")?;
        if !is_type_name(&type_name) {
            return Err(err(
                self.ptr,
                format!("invalid type name {type_name:?} at {at}"),
            ));
        }
        self.expect(Tok::LBrace, "'{'")?;
        let mut s = Schema {
            type_name,
            relations: BTreeMap::new(),
            computed: BTreeSet::new(),
            permissions: BTreeMap::new(),
            roles: BTreeMap::new(),
        };
        let mut seen_roles_block = false;
        loop {
            let at = self.at();
            match self.peek() {
                Some(Tok::RBrace) => {
                    self.pos += 1;
                    break;
                }
                Some(Tok::Ident(k)) if k == "relation" => {
                    self.pos += 1;
                    let mut names = vec![self.name("a relation name")?];
                    while self.peek() == Some(&Tok::Pipe) {
                        self.pos += 1;
                        names.push(self.name("a relation name")?);
                    }
                    self.expect(Tok::Colon, "':'")?;
                    let mut subjects = BTreeSet::new();
                    subjects.insert(self.subject()?);
                    while self.peek() == Some(&Tok::Pipe) {
                        self.pos += 1;
                        subjects.insert(self.subject()?);
                    }
                    for n in names {
                        if s.defines(&n) {
                            return Err(err(self.ptr, format!("duplicate name {n:?} at {at}")));
                        }
                        s.relations.insert(n, subjects.clone());
                    }
                }
                Some(Tok::Ident(k)) if k == "computed" => {
                    self.pos += 1;
                    let n = self.name("a computed relation name")?;
                    if s.defines(&n) {
                        return Err(err(self.ptr, format!("duplicate name {n:?} at {at}")));
                    }
                    s.computed.insert(n);
                }
                Some(Tok::Ident(k)) if k == "permission" => {
                    self.pos += 1;
                    let n = self.name("a permission name")?;
                    if s.defines(&n) {
                        return Err(err(self.ptr, format!("duplicate name {n:?} at {at}")));
                    }
                    self.expect(Tok::Eq, "'='")?;
                    let mut terms = vec![self.term()?];
                    loop {
                        match self.peek() {
                            Some(Tok::Plus) => {
                                self.pos += 1;
                                terms.push(self.term()?);
                            }
                            Some(Tok::Amp) | Some(Tok::Minus) => return self.fail("'+'"),
                            _ => break,
                        }
                    }
                    s.permissions.insert(n, terms);
                }
                Some(Tok::Ident(k)) if k == "roles" => {
                    self.pos += 1;
                    if seen_roles_block {
                        return Err(err(self.ptr, format!("duplicate roles block at {at}")));
                    }
                    seen_roles_block = true;
                    self.expect(Tok::LBrace, "'{'")?;
                    loop {
                        let at = self.at();
                        match self.peek() {
                            Some(Tok::RBrace) => {
                                self.pos += 1;
                                break;
                            }
                            Some(Tok::Ident(r)) => {
                                let Some(role) = Role::parse(r) else {
                                    return Err(err(
                                        self.ptr,
                                        format!(
                                            "unknown role {r:?} at {at} (Viewer, Commenter, Editor, Manager, Owner)"
                                        ),
                                    ));
                                };
                                self.pos += 1;
                                self.expect(Tok::Colon, "':'")?;
                                if s.roles.contains_key(&role) {
                                    return Err(err(
                                        self.ptr,
                                        format!("role {} mapped twice at {at}", role.as_str()),
                                    ));
                                }
                                let mut rels = Vec::new();
                                while let Some(Tok::Ident(n)) = self.peek() {
                                    if Role::parse(n).is_some() {
                                        break;
                                    }
                                    rels.push(self.name("a relation name")?);
                                }
                                s.roles.insert(role, rels);
                            }
                            _ => return self.fail("a role or '}'"),
                        }
                    }
                }
                _ => return self.fail("'relation', 'computed', 'permission', 'roles' or '}'"),
            }
        }
        if self.pos != self.toks.len() {
            return self.fail("end of schema");
        }
        Ok(s)
    }
}

/// Parse one schema. `pointer` locates it in error reports.
pub fn parse(src: &str, pointer: &str) -> Result<Schema, SchemaError> {
    if src.len() > MAX_SCHEMA_SOURCE {
        return Err(err(
            pointer,
            format!("schema exceeds {MAX_SCHEMA_SOURCE} bytes"),
        ));
    }
    let toks = lex(src, pointer)?;
    Parser {
        toks,
        pos: 0,
        ptr: pointer,
    }
    .schema()
}

// ---------------------------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------------------------

/// A type as the validator sees it. `container` and `accepts` come from the type registry of the
/// resources domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeView {
    pub container: bool,
    pub accepts: Vec<String>,
    pub schema: Schema,
}

/// Validate a complete set of types.
pub fn validate(types: &BTreeMap<String, TypeView>) -> Result<(), SchemaError> {
    for (name, view) in types {
        let pointer = tptr(name);
        if view.schema.type_name != *name {
            return Err(err(pointer, "schema names a different type"));
        }
        if !view.container && !view.accepts.is_empty() {
            return Err(err(pointer, "only containers accept children"));
        }
        if let Some(unknown) = view.accepts.iter().find(|a| !types.contains_key(*a)) {
            return Err(err(pointer, format!("unknown accepted type {unknown:?}")));
        }
        validate_schema(&view.schema, types)?;
    }
    Ok(())
}

fn tptr(t: &str) -> String {
    format!("/types/{t}")
}

/// Possible parent types of `t`: containers whose `accepts` include it.
fn parents_of<'a>(t: &str, all: &'a BTreeMap<String, TypeView>) -> Vec<&'a str> {
    all.iter()
        .filter(|(_, v)| v.container && v.accepts.iter().any(|a| a == t))
        .map(|(k, _)| k.as_str())
        .collect()
}

/// Validate one schema against the full type set.
fn validate_schema(s: &Schema, all: &BTreeMap<String, TypeView>) -> Result<(), SchemaError> {
    let p = tptr(&s.type_name);
    let Some(me) = all.get(&s.type_name) else {
        return Err(err(&p, "type missing from the type set"));
    };
    let is_core = s.type_name.starts_with("core.");
    // Reserved names.
    if s.defines("parent") {
        return Err(err(&p, "'parent' is reserved"));
    }
    // computed: core-only, closed set.
    for c in &s.computed {
        if !is_core || c != COMPUTED_MEMBER {
            return Err(err(
                format!("{p}/computed/{c}"),
                "computed relations are a closed core-only extension (member on core types)",
            ));
        }
    }
    // Relations: subject types resolve; link never on manager/owner.
    let mut role_rel: BTreeMap<&str, Vec<Role>> = BTreeMap::new();
    for (role, rels) in &s.roles {
        for r in rels {
            role_rel.entry(r.as_str()).or_default().push(*role);
        }
    }
    for (name, subjects) in &s.relations {
        let rp = format!("{p}/relations/{name}");
        for st in subjects {
            match st {
                SubjectType::Link => {
                    let mapped_high = role_rel
                        .get(name.as_str())
                        .is_some_and(|rs| rs.iter().any(|r| *r >= Role::Manager));
                    if LINK_FORBIDDEN_RELATIONS.contains(&name.as_str()) || mapped_high {
                        return Err(err(
                            &rp,
                            "link subjects are not allowed on manager or owner relations",
                        ));
                    }
                }
                SubjectType::Resource(t) => {
                    if !all.contains_key(t) {
                        return Err(err(&rp, format!("unknown subject type {t:?}")));
                    }
                }
                SubjectType::ResourceSet(t, r) => match all.get(t) {
                    Some(v) if v.schema.defines(r) => {}
                    Some(_) => {
                        return Err(err(&rp, format!("{t}#{r}: {r:?} is not defined on {t}")));
                    }
                    None => return Err(err(&rp, format!("unknown subject type {t:?}"))),
                },
                SubjectType::User | SubjectType::GroupMember => {}
            }
        }
    }
    // Permission terms resolve.
    let parents = parents_of(&s.type_name, all);
    for (name, terms) in &s.permissions {
        let pp = format!("{p}/permissions/{name}");
        for term in terms {
            match term {
                Term::Name(n) => {
                    if !s.defines(n) {
                        return Err(err(&pp, format!("{n:?} is not defined")));
                    }
                }
                Term::Parent(q) => {
                    if parents.is_empty() {
                        return Err(err(
                            &pp,
                            format!("parent->{q}: the type is not containable"),
                        ));
                    }
                    for par in &parents {
                        let defined = all.get(*par).is_some_and(|v| v.schema.defines(q));
                        if !defined {
                            return Err(err(
                                &pp,
                                format!(
                                    "parent->{q}: {q:?} is not defined on possible parent {par}"
                                ),
                            ));
                        }
                    }
                }
                Term::Arrow(r, q) => {
                    let Some(subjects) = s.relations.get(r) else {
                        return Err(err(&pp, format!("{r}->{q}: {r:?} is not a relation")));
                    };
                    for st in subjects {
                        let SubjectType::Resource(t) = st else {
                            return Err(err(
                                &pp,
                                format!("{r}->{q}: arrows need resource-typed relations"),
                            ));
                        };
                        if !all.get(t).is_some_and(|v| v.schema.defines(q)) {
                            return Err(err(&pp, format!("{r}->{q}: {q:?} is not defined on {t}")));
                        }
                    }
                }
            }
        }
    }
    // Same-instance permission references form a DAG.
    check_dag(s, &p)?;
    // Arrow chains.
    for name in s.permissions.keys() {
        let mut path = Vec::new();
        let h = hops(&s.type_name, name, all, &mut path);
        if h > MAX_ARROW_HOPS {
            return Err(err(
                format!("{p}/permissions/{name}"),
                format!("arrow chain of {h} hops exceeds {MAX_ARROW_HOPS}"),
            ));
        }
    }
    if s.type_name == CORE_TENANT {
        // core.tenant is not shareable: §8.7 gives it neither roles nor the required names.
        if !s.roles.is_empty() {
            return Err(err(format!("{p}/roles"), "core.tenant has no share roles"));
        }
        return Ok(());
    }
    // Required permission names.
    for req in REQUIRED_PERMISSIONS {
        if !s.permissions.contains_key(req) {
            return Err(err(
                format!("{p}/permissions/{req}"),
                format!("required permission {req:?} is missing"),
            ));
        }
    }
    if me.container && !s.permissions.contains_key(CONTAINER_PERMISSION) {
        return Err(err(
            format!("{p}/permissions/{CONTAINER_PERMISSION}"),
            "containers must define create_child",
        ));
    }
    // Roles: every standard role maps to ≥ 1 relation of this type.
    for role in Role::ALL {
        let rp = format!("{p}/roles/{}", role.as_str());
        match s.roles.get(&role) {
            Some(rels) if !rels.is_empty() => {
                for r in rels {
                    if !s.relations.contains_key(r) {
                        return Err(err(&rp, format!("{r:?} is not a relation")));
                    }
                }
            }
            _ => {
                return Err(err(
                    &rp,
                    "every standard role maps to at least one relation",
                ));
            }
        }
    }
    // Role ordering in effective permissions, evaluated symbolically.
    let mut prev: Option<(Role, BTreeSet<String>)> = None;
    for role in Role::ALL {
        let rels: BTreeSet<&str> = s
            .roles
            .get(&role)
            .map(|v| v.iter().map(String::as_str).collect())
            .unwrap_or_default();
        let eff: BTreeSet<String> = s
            .permissions
            .keys()
            .filter(|perm| grants_symbolically(s, perm, &rels, &mut BTreeSet::new()))
            .cloned()
            .collect();
        if let Some((lower, lower_eff)) = &prev
            && !eff.is_superset(lower_eff)
        {
            let missing: Vec<&String> = lower_eff.difference(&eff).collect();
            return Err(err(
                format!("{p}/roles/{}", role.as_str()),
                format!(
                    "{} must include every permission of {} (missing {missing:?})",
                    role.as_str(),
                    lower.as_str()
                ),
            ));
        }
        prev = Some((role, eff));
    }
    Ok(())
}

/// The permissions holding exactly `role`'s relations on a resource grants (symbolic
/// evaluation, as the role-ordering validation uses).
pub fn role_permissions(s: &Schema, role: Role) -> BTreeSet<String> {
    let rels: BTreeSet<&str> = s
        .roles
        .get(&role)
        .map(|v| v.iter().map(String::as_str).collect())
        .unwrap_or_default();
    s.permissions
        .keys()
        .filter(|perm| grants_symbolically(s, perm, &rels, &mut BTreeSet::new()))
        .cloned()
        .collect()
}

/// Whether holding exactly `rels` on a resource (and nothing anywhere else) grants `perm`.
fn grants_symbolically(
    s: &Schema,
    perm: &str,
    rels: &BTreeSet<&str>,
    visiting: &mut BTreeSet<String>,
) -> bool {
    if rels.contains(perm) {
        return true;
    }
    let Some(terms) = s.permissions.get(perm) else {
        return false;
    };
    if !visiting.insert(perm.to_owned()) {
        return false;
    }
    let r = terms.iter().any(|t| match t {
        Term::Name(n) => grants_symbolically(s, n, rels, visiting),
        Term::Parent(_) | Term::Arrow(..) => false,
    });
    visiting.remove(perm);
    r
}

fn check_dag(s: &Schema, p: &str) -> Result<(), SchemaError> {
    // 0 = unvisited, 1 = on stack, 2 = done
    fn visit(
        s: &Schema,
        n: &str,
        state: &mut BTreeMap<String, u8>,
        p: &str,
    ) -> Result<(), SchemaError> {
        match state.get(n).copied() {
            Some(2) => return Ok(()),
            Some(1) => {
                return Err(err(
                    format!("{p}/permissions/{n}"),
                    "permission references form a cycle",
                ));
            }
            _ => {}
        }
        state.insert(n.to_owned(), 1);
        if let Some(terms) = s.permissions.get(n) {
            for t in terms {
                if let Term::Name(m) = t
                    && s.permissions.contains_key(m)
                {
                    visit(s, m, state, p)?;
                }
            }
        }
        state.insert(n.to_owned(), 2);
        Ok(())
    }
    let mut state = BTreeMap::new();
    for n in s.permissions.keys() {
        visit(s, n, &mut state, p)?;
    }
    Ok(())
}

/// Longest arrow chain starting at `(type, name)`. A path that returns to a `(type, name)`
/// already on it (recursion such as `parent->view` on a self-nesting folder) ends there: that
/// recursion is bounded at evaluation time by the depth limit (256), not by the schema.
fn hops(
    t: &str,
    name: &str,
    all: &BTreeMap<String, TypeView>,
    path: &mut Vec<(String, String)>,
) -> usize {
    let key = (t.to_owned(), name.to_owned());
    if path.contains(&key) || path.len() > 64 {
        return 0;
    }
    let Some(v) = all.get(t) else { return 0 };
    let Some(terms) = v.schema.permissions.get(name) else {
        return 0;
    };
    path.push(key);
    let mut best = 0;
    for term in terms {
        let h = match term {
            Term::Name(n) => hops(t, n, all, path),
            Term::Parent(q) => parents_of(t, all)
                .into_iter()
                .map(|par| 1 + hops(par, q, all, path))
                .max()
                .unwrap_or(1),
            Term::Arrow(r, q) => v
                .schema
                .relations
                .get(r)
                .into_iter()
                .flatten()
                .filter_map(|st| match st {
                    SubjectType::Resource(tt) => Some(1 + hops(tt, q, all, path)),
                    _ => None,
                })
                .max()
                .unwrap_or(1),
        };
        best = best.max(h);
    }
    path.pop();
    best
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core_schemas;

    const GOOD: &str = "x.doc {
      relation owner: user | group#member
      relation manager: user | group#member
      relation editor | commenter | viewer: user | group#member | link
      permission view = viewer + commenter + editor + manager + owner + parent->view
      permission view_shares = view
      permission comment = commenter + editor + manager + owner
      permission edit = editor + manager + owner
      permission move = manager + owner
      permission trash = move
      permission share = manager + owner
      permission manage_inheritance = share
      permission own = owner
      roles { Viewer: viewer Commenter: commenter Editor: editor Manager: manager Owner: owner }
    }";

    /// The core types and `x.doc`, which a space accepts.
    fn with(source: &str) -> Result<BTreeMap<String, TypeView>, SchemaError> {
        let mut types = core_schemas::types()?;
        types
            .get_mut(CORE_SPACE)
            .unwrap()
            .accepts
            .push("x.doc".into());
        let view = TypeView {
            container: false,
            accepts: vec![],
            schema: parse(source, "/types/x.doc")?,
        };
        types.insert("x.doc".into(), view);
        Ok(types)
    }

    fn rejected(types: Result<BTreeMap<String, TypeView>, SchemaError>, needle: &str) {
        let error = types.and_then(|types| validate(&types)).expect_err(needle);
        assert!(
            error.detail.contains(needle) || error.pointer.contains(needle),
            "expected {needle:?} in {error:?}"
        );
        assert_eq!(Error::from(error).field_errors()[0].code, SCHEMA_INVALID);
    }

    /// `GOOD` with one change must be refused for the reason `needle`.
    #[track_caller]
    fn reject(from: &str, to: &str, needle: &str) {
        assert!(GOOD.contains(from), "{from:?}");
        rejected(with(&GOOD.replace(from, to)), needle);
    }

    #[test]
    fn a_good_schema_validates() {
        let types = with(GOOD).unwrap();
        validate(&types).unwrap();
        assert_eq!(
            types["x.doc"].schema.permissions["view"].last(),
            Some(&Term::Parent("view".into()))
        );
    }

    #[test]
    fn syntax_errors_are_rejected() {
        let share = "permission share = manager + owner";
        reject(share, "permission share = manager & owner", "not supported");
        reject(share, "permission share = manager - owner", "not supported");
        reject(share, "permission share = parent", "needs '->'");
        reject(
            share,
            "permission share = owner permission edit = owner",
            "duplicate",
        );
        reject("x.doc {", "x.doc ", "expected");
        reject("relation owner:", "relation Owner:", "invalid name");
        reject(
            "owner: user | group#member",
            "owner: group#admin",
            "group#member",
        );
        reject("owner: user", "owner: service", "reserved");
        rejected(with(&format!("{GOOD} trailing")), "end of schema");
        rejected(with(&GOOD.replace("x.doc", "y.doc")), "different type");
    }

    #[test]
    fn names_have_to_resolve() {
        reject(
            "permission own = owner",
            "permission own = ownr",
            "not defined",
        );
        reject("owner: user", "owner: nope.type", "unknown subject type");
        reject(
            "parent->view",
            "parent->nothing",
            "not defined on possible parent",
        );
        reject(
            "own = owner",
            "own = owner + viewer->view",
            "resource-typed",
        );
        reject("own = owner", "own = owner + nope->view", "not a relation");
        reject(
            "permission share = manager + owner",
            "permission share = manager + owner + manage_inheritance",
            "cycle",
        );
        // Nothing accepts the type, so it has no parent.
        let mut types = with(GOOD).unwrap();
        types.get_mut(CORE_SPACE).unwrap().accepts.pop();
        rejected(Ok(types), "not containable");
    }

    #[test]
    fn links_never_manage_or_own() {
        reject(
            "manager: user | group#member",
            "manager: user | link",
            "link subjects",
        );
        reject("owner: user | group#member", "owner: link", "link subjects");
        // Another relation name with the role Owner does not help.
        let renamed = GOOD
            .replace("relation owner: user | group#member", "relation boss: link")
            .replace("+ owner", "+ boss")
            .replace("own = owner", "own = boss")
            .replace("Owner: owner", "Owner: boss");
        rejected(with(&renamed), "link subjects");
    }

    #[test]
    fn required_permissions_and_ordered_roles() {
        reject("permission own = owner\n", "", "\"own\" is missing");
        reject("Commenter: commenter", "Commenter:", "Commenter");
        reject(" Manager: manager", "", "Manager");
        reject("Viewer: viewer", "Viewer: view", "not a relation");
        // Manager without `comment`, which Editor has; Viewer with `share`, which Commenter lacks.
        reject(
            "comment = commenter + editor + manager",
            "comment = commenter + editor",
            "Manager must include",
        );
        reject(
            "share = manager + owner",
            "share = manager + owner + viewer",
            "Commenter must include",
        );
        reject(
            "relation manager:",
            "computed member relation manager:",
            "core-only",
        );
        let mut types = with(GOOD).unwrap();
        types.get_mut("x.doc").unwrap().container = true;
        rejected(Ok(types), "create_child");
    }

    #[test]
    fn arrow_chains_are_limited() {
        // t0 -> t1 -> ... -> t(n-1), each with `next->view`.
        let chain = |n: usize| {
            let mut types = core_schemas::types().unwrap();
            for i in 0..n {
                let (next, via) = if i + 1 == n {
                    (String::new(), "")
                } else {
                    (format!("relation next: h.t{} ", i + 1), " + next->view")
                };
                let source = GOOD
                    .replace("x.doc", &format!("h.t{i}"))
                    .replace(" + parent->view", via)
                    .replace("relation manager:", &format!("{next}relation manager:"));
                let view = TypeView {
                    container: false,
                    accepts: vec![],
                    schema: parse(&source, "").unwrap(),
                };
                types.insert(format!("h.t{i}"), view);
            }
            types
        };
        validate(&chain(MAX_ARROW_HOPS + 1)).unwrap();
        rejected(Ok(chain(MAX_ARROW_HOPS + 2)), "exceeds 8");
    }
}
