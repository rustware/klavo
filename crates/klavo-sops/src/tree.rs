//! The format-independent document tree.

/// A node of a document: a map, a list or a scalar.
#[derive(Clone, Debug, PartialEq)]
pub enum Node {
    Map(Vec<Entry>),
    List(Vec<Entry>),
    Scalar(Scalar),
}

/// One entry of a map or list, in file order. Comments are entries too, so
/// they keep their place.
#[derive(Clone, Debug, PartialEq)]
pub enum Entry {
    /// A key and its value (maps).
    Pair(String, Node),
    /// A value (lists).
    Item(Node),
    /// A comment.
    Comment(Comment),
}

/// A comment, without its leading `#`.
#[derive(Clone, Debug, PartialEq)]
pub struct Comment {
    pub text: String,
    /// Whether it followed a value on the same line.
    pub inline: bool,
}

/// A scalar value. Two NaN floats compare equal: a document holding `.nan`
/// equals itself.
#[derive(Clone, Debug)]
pub enum Scalar {
    Str(String),
    Int(i64),
    Float(f64),
    Bool(bool),
    /// A YAML timestamp, as Go's `time.MarshalText` writes it (RFC 3339 with
    /// nanoseconds, trailing zeros dropped, `Z` for UTC).
    Time(String),
    Null,
}

impl PartialEq for Scalar {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Scalar::Str(a), Scalar::Str(b)) => a == b,
            (Scalar::Int(a), Scalar::Int(b)) => a == b,
            (Scalar::Float(a), Scalar::Float(b)) => a == b || (a.is_nan() && b.is_nan()),
            (Scalar::Bool(a), Scalar::Bool(b)) => a == b,
            (Scalar::Time(a), Scalar::Time(b)) => a == b,
            (Scalar::Null, Scalar::Null) => true,
            _ => false,
        }
    }
}

impl Scalar {
    /// The bytes sops encrypts and hashes for this value.
    pub fn sops_bytes(&self) -> Vec<u8> {
        match self {
            Scalar::Str(s) | Scalar::Time(s) => s.as_bytes().to_vec(),
            Scalar::Int(i) => i.to_string().into_bytes(),
            Scalar::Float(f) => format_float(*f).into_bytes(),
            Scalar::Bool(true) => b"True".to_vec(),
            Scalar::Bool(false) => b"False".to_vec(),
            Scalar::Null => Vec::new(),
        }
    }

    /// The `type:` sops records for this value.
    pub fn type_tag(&self) -> &'static str {
        match self {
            Scalar::Str(_) | Scalar::Null => "str",
            Scalar::Int(_) => "int",
            Scalar::Float(_) => "float",
            Scalar::Bool(_) => "bool",
            Scalar::Time(_) => "time",
        }
    }
}

/// Go's `strconv.FormatFloat(f, 'f', -1, 64)`.
fn format_float(f: f64) -> String {
    if f.is_nan() {
        "NaN".into()
    } else if f == f64::INFINITY {
        "+Inf".into()
    } else if f == f64::NEG_INFINITY {
        "-Inf".into()
    } else {
        format!("{f}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nan_equals_nan() {
        assert_eq!(Scalar::Float(f64::NAN), Scalar::Float(f64::NAN));
        assert_ne!(Scalar::Float(f64::NAN), Scalar::Float(1.0));
        assert_ne!(Scalar::Int(1), Scalar::Float(1.0));
    }

    #[test]
    fn scalar_bytes() {
        assert_eq!(Scalar::Float(1e10).sops_bytes(), b"10000000000");
        assert_eq!(Scalar::Float(0.5).sops_bytes(), b"0.5");
        assert_eq!(
            Scalar::Float(1.8446744073709552e19).sops_bytes(),
            b"18446744073709552000"
        );
        assert_eq!(Scalar::Float(f64::INFINITY).sops_bytes(), b"+Inf");
        assert_eq!(Scalar::Float(f64::NEG_INFINITY).sops_bytes(), b"-Inf");
        assert_eq!(Scalar::Bool(true).sops_bytes(), b"True");
        assert_eq!(Scalar::Bool(false).sops_bytes(), b"False");
        assert_eq!(Scalar::Int(-3).sops_bytes(), b"-3");
        assert_eq!(Scalar::Str("x y".into()).sops_bytes(), b"x y");
    }

    #[test]
    fn type_tags() {
        assert_eq!(Scalar::Str(String::new()).type_tag(), "str");
        assert_eq!(Scalar::Int(1).type_tag(), "int");
        assert_eq!(Scalar::Float(1.0).type_tag(), "float");
        assert_eq!(Scalar::Bool(true).type_tag(), "bool");
    }
}
