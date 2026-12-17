//! Worst-case fixed storage per global element, at the schema's maxima.
//!
//! The question it answers is whether the crate could decode without a heap:
//! most string and binary values carry a `maxLength` and most repetitions a
//! `maxOccurs`, so most messages have a largest form, and this sizes it as flat
//! storage — what an allocation-free decoder would have to reserve. Where the
//! schema sets no bound, it names the field that has none.
//!
//! The model is deliberately plain: a string is `maxLength` × 4 bytes (UTF-8
//! at worst), binary is `maxLength` bytes, a number 8, a boolean or an
//! enumeration 1; an optional field or a choice adds a one-byte tag. It is an
//! estimate of the order of magnitude, not of a particular layout.
//!
//! `xmldsig` content and `xs:ID` attributes are left out and reported as
//! flags: their schemas bound nothing, so any allocation-free design caps them
//! by policy rather than by schema.

use std::collections::BTreeMap;

use crate::layout::{Branch, Field, Item, Layout};
use crate::xsd::{QName, Schema, TypeDef, TypeRef, UNBOUNDED, XSD_NS};

const XMLDSIG_NS: &str = "http://www.w3.org/2000/09/xmldsig#";

/// What a type needs at its maxima.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Size {
    /// Bytes of flat storage.
    Bytes(u64),
    /// No bound, and the field responsible: an unbounded `maxOccurs`, a value
    /// with no `maxLength`, or recursion.
    Unbounded(String),
}

impl Size {
    fn add(self, other: Self) -> Self {
        match (self, other) {
            (Self::Bytes(a), Self::Bytes(b)) => Self::Bytes(a.saturating_add(b)),
            (u @ Self::Unbounded(_), _) | (_, u @ Self::Unbounded(_)) => u,
        }
    }

    fn times(self, n: u32) -> Self {
        match self {
            Self::Bytes(a) => Self::Bytes(a.saturating_mul(u64::from(n))),
            u @ Self::Unbounded(_) => u,
        }
    }

    fn larger(self, other: Self) -> Self {
        match (self, other) {
            (Self::Bytes(a), Self::Bytes(b)) => Self::Bytes(a.max(b)),
            (u @ Self::Unbounded(_), _) | (_, u @ Self::Unbounded(_)) => u,
        }
    }

    /// Bytes, or `None` when unbounded — for sorting.
    pub(crate) const fn bytes(&self) -> Option<u64> {
        match self {
            Self::Bytes(n) => Some(*n),
            Self::Unbounded(_) => None,
        }
    }
}

/// One global element's measurement.
pub(crate) struct Measure {
    pub(crate) size: Size,
    /// Whether the element can carry `xmldsig` content, which is not counted.
    pub(crate) signed: bool,
    /// Whether it has an unbounded `xs:ID`, which is not counted.
    pub(crate) ids: bool,
}

/// Sizes a schema set's global elements.
pub(crate) struct Sizer<'a> {
    schema: &'a Schema,
    namespaces: std::collections::BTreeSet<String>,
}

impl<'a> Sizer<'a> {
    pub(crate) const fn new(
        schema: &'a Schema,
        namespaces: std::collections::BTreeSet<String>,
    ) -> Self {
        Self { schema, namespaces }
    }

    /// Every global element in the selected namespaces, by local name.
    pub(crate) fn all(&self) -> BTreeMap<String, Measure> {
        let mut out = BTreeMap::new();
        for element in &self.schema.global_elements {
            if !self.namespaces.is_empty() && !self.namespaces.contains(&element.name.namespace) {
                continue;
            }
            if let Some(TypeDef::Complex(ct)) = self.schema.resolve(&element.type_ref)
                && ct.is_abstract
            {
                continue;
            }
            let mut walk = Walk { path: Vec::new(), signed: false, ids: false };
            let size = self.of(&element.type_ref, &element.name.local, &mut walk);
            out.insert(
                element.name.local.clone(),
                Measure { size, signed: walk.signed, ids: walk.ids },
            );
        }
        out
    }

    fn of(&self, type_ref: &TypeRef, name: &str, walk: &mut Walk) -> Size {
        let Some(TypeDef::Complex(ct)) = self.schema.resolve(type_ref) else {
            return self.simple(type_ref, name, walk);
        };
        let named = if let TypeRef::Named(q) = type_ref { Some(q) } else { None };
        if let Some(q) = named {
            if walk.path.contains(q) {
                return Size::Unbounded(format!("{name} (recursive)"));
            }
            walk.path.push(q.clone());
        }
        let size = match Layout::of(self.schema, ct) {
            Ok(layout) => {
                layout.items.iter().fold(Size::Bytes(0), |acc, item| acc.add(self.item(item, walk)))
            }
            Err(_) => Size::Unbounded(format!("{name} (no layout)")),
        };
        if named.is_some() {
            walk.path.pop();
        }
        size
    }

    fn item(&self, item: &Item, walk: &mut Walk) -> Size {
        match item {
            Item::Attribute(f) | Item::Element(f) => self.field(f, walk),
            Item::Characters(t) => self.simple(t, "text", walk),
            // The codec refuses undeclared content, so a wildcard holds nothing.
            Item::Wildcard { .. } => Size::Bytes(0),
            Item::Choice { branches, max, .. } => {
                let widest = branches
                    .iter()
                    .filter_map(Branch::field)
                    .fold(Size::Bytes(0), |acc, f| acc.larger(self.field(f, walk)));
                Size::Bytes(1).add(widest).times(*max)
            }
        }
    }

    fn field(&self, f: &Field, walk: &mut Walk) -> Size {
        if f.name.namespace == XMLDSIG_NS {
            walk.signed = true;
            return Size::Bytes(0);
        }
        if f.max == UNBOUNDED {
            return Size::Unbounded(format!("{} (maxOccurs unbounded)", f.name.local));
        }
        let one = self.of(&f.type_ref, &f.name.local, walk);
        let tag = if f.min < f.max { Size::Bytes(1) } else { Size::Bytes(0) };
        one.times(f.max).add(tag)
    }

    fn simple(&self, type_ref: &TypeRef, name: &str, walk: &mut Walk) -> Size {
        let mut max_length: Option<usize> = None;
        let mut current = type_ref.clone();
        for _ in 0..16 {
            match self.schema.resolve(&current) {
                Some(TypeDef::Simple(st)) => {
                    if !st.enumeration.is_empty() {
                        return Size::Bytes(1);
                    }
                    if let Some(v) = st.max_length {
                        max_length = Some(max_length.map_or(v, |c| c.min(v)));
                    }
                    let Some(base) = st.base.clone() else { break };
                    current = TypeRef::Named(base);
                }
                _ => break,
            }
        }
        let TypeRef::Named(QName { namespace, local }) = &current else {
            return Size::Unbounded(format!("{name} (anonymous type)"));
        };
        if namespace != XSD_NS {
            return Size::Unbounded(format!("{name} ({local})"));
        }
        let bytes = |per: u64| {
            max_length.map_or_else(
                || Size::Unbounded(format!("{name} (xs:{local}, no maxLength)")),
                |n| Size::Bytes(n as u64 * per),
            )
        };
        match local.as_str() {
            "ID" if max_length.is_none() => {
                walk.ids = true;
                Size::Bytes(0)
            }
            "boolean" => Size::Bytes(1),
            "string" | "anyURI" | "ID" | "NCName" | "token" | "Name" | "normalizedString" => {
                bytes(4)
            }
            "hexBinary" | "base64Binary" => bytes(1),
            _ => Size::Bytes(8),
        }
    }
}

struct Walk {
    path: Vec<QName>,
    signed: bool,
    ids: bool,
}
