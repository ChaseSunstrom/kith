//! A serde `Deserializer` over a parsed [`Node`]. The target type decides how a
//! scalar is read, so nothing is coerced behind the schema's back, and every
//! error is stamped with the position of the node it was raised on.
//!
//! The same one reads a JSON value as it stands ([`from_json`]), with JSON's types: one
//! `Deserialize` per type in the binary, not one for each format.

use crate::parse::{Key, Node, Value, parse};
use crate::{Error, Plain, Pos, resolve};
use serde::de::{self, DeserializeOwned, DeserializeSeed, IntoDeserializer, Unexpected, Visitor};
use serde_json::Value as Json;

impl de::Error for Error {
    fn custom<T: std::fmt::Display>(msg: T) -> Self {
        Error {
            msg: msg.to_string(),
            pos: None,
        }
    }
}

pub fn from_node<T: DeserializeOwned>(node: &Node) -> Result<T, Error> {
    T::deserialize(De::Yaml(node))
}

/// Read JSON by the same code as YAML, with JSON's types: a number, a bool or a null is no
/// string nor a variant's name, as serde_json has it. The errors have no position.
///
/// Raft's log is read by this, so it must go on taking what it ever took. That is more than
/// serde_json does: what is left of an array longer than its type is passed over, and so is a
/// value under the name of a plain variant (`{"tcp": 1}` is `tcp`). [`one_way`] says of a value
/// whether it has any of that.
pub fn from_json<T: DeserializeOwned>(json: &Json) -> Result<T, Error> {
    T::deserialize(De::Json(json, Rest::PassedOver))
}

/// `serde_json::from_value`, which takes and refuses the same, by the code of the readers above:
/// that one takes the value itself, and is a second reader of the type in the binary. (A map with
/// keys that are not strings is that one's alone.)
pub fn from_value<T: DeserializeOwned>(json: &Json) -> Result<T, Error> {
    T::deserialize(De::Json(json, Rest::Refused))
}

/// Whether `json` reads as a `T` in one way only: what [`from_json`] passes over is refused, and a
/// plain variant is its name, a string. (`{"tcp": null}` is refused too, which serde_json takes for
/// `tcp`: who compares the value with `"tcp"` would not see it.)
pub fn one_way<T: DeserializeOwned>(json: &Json) -> Result<(), Error> {
    Field::one_way(json).read::<T>().map(drop)
}

/// What becomes of the part of a JSON value that its type has no place for.
#[derive(Clone, Copy, PartialEq)]
enum Rest {
    PassedOver,
    Refused,
    /// Refused, and so is a plain variant written as anything but its name.
    OneWay,
}

/// One field of a struct, handed over unread: see [`Doc::apart`].
pub struct Field<'a>(De<'a>);

impl<'a> From<Doc<'a>> for Field<'a> {
    fn from(doc: Doc<'a>) -> Self {
        Field(doc.de())
    }
}

impl<'a> Field<'a> {
    /// `json`, to be read as [`one_way`] does.
    pub fn one_way(json: &'a Json) -> Self {
        Field(De::Json(json, Rest::OneWay))
    }
}

impl Field<'_> {
    pub fn read<T: DeserializeOwned>(self) -> Result<T, Error> {
        T::deserialize(self.0)
    }
}

/// A document of either format, JSON as [`from_json`] reads it.
#[derive(Clone, Copy)]
pub enum Doc<'a> {
    Yaml(&'a Node),
    Json(&'a Json),
}

impl<'a> Doc<'a> {
    fn de(self) -> De<'a> {
        match self {
            Doc::Yaml(node) => De::Yaml(node),
            Doc::Json(json) => De::Json(json, Rest::PassedOver),
        }
    }

    /// The struct `T` out of a mapping, with the field `name` read by `read` when its turn comes,
    /// not by `T`, which has it as an `Option<()>` and is given `None`. A struct that differs from
    /// others in one field's type is then read by the same code as they are, and refuses the same
    /// first fault as if it read that field itself.
    pub fn apart<T: DeserializeOwned>(
        self,
        name: &'static str,
        read: &mut dyn FnMut(Field) -> Result<(), Error>,
    ) -> Result<T, Error> {
        T::deserialize(Apart {
            doc: self.de(),
            name,
            read,
        })
    }
}

/// Parse a source holding exactly one document.
pub fn from_str<T: DeserializeOwned>(src: &str) -> Result<T, Error> {
    match parse(src)?.as_slice() {
        [doc] => from_node(doc),
        docs => Err(Error {
            msg: format!("expected one document, found {}", docs.len()),
            pos: None,
        }),
    }
}

/// Stamp an error with `pos` unless a deeper node already did.
fn at<T>(pos: Option<Pos>, result: Result<T, Error>) -> Result<T, Error> {
    result.map_err(|mut e| {
        e.pos = e.pos.or(pos);
        e
    })
}

/// What is read: a node of YAML, or a value of JSON.
#[derive(Clone, Copy)]
enum De<'a> {
    Yaml(&'a Node),
    Json(&'a Json, Rest),
}

/// What it is, when nothing says what is wanted.
enum Is<'a> {
    Scalar(Plain<'a>),
    Seq(Seq<'a>),
    Map(Map<'a>),
}

impl<'a> De<'a> {
    fn pos(self) -> Option<Pos> {
        match self {
            De::Yaml(node) => Some(node.pos),
            De::Json(..) => None,
        }
    }

    fn is(self) -> Is<'a> {
        match self {
            De::Yaml(node) => match &node.value {
                Value::Scalar { text, plain: false } => Is::Scalar(Plain::Str(text)),
                Value::Scalar { text, plain: true } => Is::Scalar(resolve(text)),
                Value::Seq(items) => Is::Seq(Seq::Yaml(items.iter())),
                Value::Map(entries) => Is::Map(Map {
                    entries: Entries::Yaml(entries.iter()),
                    value: None,
                }),
            },
            De::Json(json, rest) => match json {
                Json::Null => Is::Scalar(Plain::Null),
                Json::Bool(b) => Is::Scalar(Plain::Bool(*b)),
                Json::Number(n) => Is::Scalar(match (n.as_i64(), n.as_u64()) {
                    (Some(i), _) => Plain::Int(i),
                    (None, Some(u)) => Plain::UInt(u),
                    (None, None) => Plain::Float(n.as_f64().unwrap_or(f64::NAN)),
                }),
                Json::String(s) => Is::Scalar(Plain::Str(s)),
                Json::Array(items) => Is::Seq(Seq::Json(items.iter(), rest)),
                Json::Object(fields) => Is::Map(Map {
                    entries: Entries::Json(fields.iter(), rest),
                    value: None,
                }),
            },
        }
    }

    fn is_json(self) -> bool {
        matches!(self, De::Json(..))
    }

    fn refuses_rest(self) -> bool {
        matches!(self, De::Json(_, Rest::Refused | Rest::OneWay))
    }

    fn is_null(self) -> bool {
        match self {
            De::Yaml(node) => {
                matches!(&node.value, Value::Scalar { text, plain: true } if resolve(text) == Plain::Null)
            }
            De::Json(json, _) => json.is_null(),
        }
    }

    /// What JSON's reader says of this where `wanted` is wanted.
    fn json_refuses(self, wanted: &dyn de::Expected) -> Error {
        let unexpected = match self.is() {
            Is::Scalar(Plain::Null) => Unexpected::Other("null"),
            Is::Scalar(Plain::Bool(b)) => Unexpected::Bool(b),
            Is::Scalar(Plain::Int(i)) => Unexpected::Signed(i),
            Is::Scalar(Plain::UInt(u)) => Unexpected::Unsigned(u),
            Is::Scalar(Plain::Float(f)) => Unexpected::Float(f),
            Is::Scalar(Plain::Str(s)) => Unexpected::Str(s),
            Is::Seq(_) => Unexpected::Seq,
            Is::Map(_) => Unexpected::Map,
        };
        de::Error::invalid_type(unexpected, wanted)
    }

    /// A null where something else is wanted, as YAML's reader says it or as serde_json does.
    fn null(self, wanted: &dyn de::Expected) -> Error {
        let null = match self {
            De::Json(..) => Unexpected::Other("null"),
            De::Yaml(_) => Unexpected::Unit,
        };
        de::Error::invalid_type(null, wanted)
    }
}

/// What reads as anything (`deserialize_any`), but a null from JSON is refused as serde_json
/// refuses it. (From YAML a null is read as `()` and refused by what wanted something else.)
macro_rules! not_null {
    ($($name:ident($($arg:ident: $ty:ty),*))*) => {$(
        fn $name<V: Visitor<'de>>(self, $($arg: $ty,)* v: V) -> Result<V::Value, Error> {
            if self.is_json() && self.is_null() {
                return Err(self.null(&v));
            }
            self.deserialize_any(v)
        }
    )*};
}

impl<'de> de::Deserializer<'de> for De<'_> {
    type Error = Error;

    fn deserialize_any<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Error> {
        let result = match self.is() {
            Is::Scalar(Plain::Null) => v.visit_unit(),
            Is::Scalar(Plain::Bool(b)) => v.visit_bool(b),
            Is::Scalar(Plain::Int(i)) => v.visit_i64(i),
            Is::Scalar(Plain::UInt(u)) => v.visit_u64(u),
            Is::Scalar(Plain::Float(f)) => v.visit_f64(f),
            Is::Scalar(Plain::Str(s)) => v.visit_str(s),
            Is::Seq(mut items) => match v.visit_seq(&mut items) {
                // (serde_json refuses what its reader left: an array of three read as a pair.)
                Ok(_) if self.refuses_rest() && items.len() > 0 => Err(items.left_over(self)),
                read => read,
            },
            Is::Map(entries) => v.visit_map(entries),
        };
        at(self.pos(), result)
    }

    /// A string field takes any scalar's raw text: `1.0`, `no` and `true` stay strings.
    fn deserialize_str<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Error> {
        match self {
            _ if self.is_null() => at(self.pos(), Err(self.null(&v))),
            De::Yaml(Node {
                value: Value::Scalar { text, .. },
                ..
            }) => at(self.pos(), v.visit_str(text)),
            _ => self.deserialize_any(v),
        }
    }

    fn deserialize_string<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Error> {
        self.deserialize_str(v)
    }

    fn deserialize_char<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Error> {
        self.deserialize_str(v)
    }

    fn deserialize_identifier<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Error> {
        self.deserialize_str(v)
    }

    fn deserialize_option<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Error> {
        if self.is_null() {
            v.visit_none()
        } else {
            v.visit_some(self)
        }
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(self, _: &'static str, v: V) -> Result<V::Value, Error> {
        v.visit_newtype_struct(self)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _: &'static str,
        _: &'static [&'static str],
        v: V,
    ) -> Result<V::Value, Error> {
        // (YAML's name of a variant is its text, whatever it would read as.)
        let name = match self {
            De::Yaml(Node {
                value: Value::Scalar { text, .. },
                ..
            }) => Some(text),
            De::Json(Json::String(text), _) => Some(text),
            _ => None,
        };
        let result = match (name, self.is()) {
            (Some(name), _) => v.visit_enum(name.as_str().into_deserializer()),
            // (As serde_json says it.)
            (None, Is::Scalar(_)) => Err(self.json_refuses(&"string or map")),
            (None, Is::Map(mut map)) if map.entries.len() == 1 => {
                let (name, value) = map.entries.next().expect("it has one");
                v.visit_enum(Variant(name, value))
            }
            _ => Err(de::Error::custom("expected a variant name or a map with a single key")),
        };
        at(self.pos(), result)
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Error> {
        v.visit_unit()
    }

    not_null! {
        deserialize_bool() deserialize_i8() deserialize_i16() deserialize_i32() deserialize_i64()
        deserialize_i128() deserialize_u8() deserialize_u16() deserialize_u32() deserialize_u64()
        deserialize_u128() deserialize_f32() deserialize_f64() deserialize_bytes() deserialize_byte_buf()
        deserialize_seq() deserialize_map() deserialize_tuple(_len: usize)
        deserialize_tuple_struct(_name: &'static str, _len: usize)
        deserialize_struct(_name: &'static str, _fields: &'static [&'static str])
    }

    serde::forward_to_deserialize_any! { unit unit_struct }
}

enum Seq<'a> {
    Yaml(std::slice::Iter<'a, Node>),
    Json(std::slice::Iter<'a, Json>, Rest),
}

impl Seq<'_> {
    fn len(&self) -> usize {
        match self {
            Seq::Yaml(items) => items.len(),
            Seq::Json(items, _) => items.len(),
        }
    }

    /// Why `whole`, a list its type read all but these items of, is refused.
    fn left_over(&self, whole: De) -> Error {
        match whole {
            De::Json(Json::Array(items), Rest::OneWay) => {
                let (all, read) = (items.len(), items.len() - self.len());
                de::Error::custom(format!("a list of {all} where {read} are read"))
            }
            De::Json(Json::Array(items), _) => de::Error::invalid_length(items.len(), &"fewer elements in array"),
            _ => de::Error::invalid_length(self.len(), &"fewer elements in array"),
        }
    }
}

impl<'de> de::SeqAccess<'de> for &mut Seq<'_> {
    type Error = Error;

    fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>, Error> {
        let item = match self {
            Seq::Yaml(items) => items.next().map(De::Yaml),
            Seq::Json(items, rest) => items.next().map(|item| De::Json(item, *rest)),
        };
        item.map(|item| at(item.pos(), seed.deserialize(item))).transpose()
    }
}

/// A key: its text, and where it stands.
struct Name<'a>(&'a str, Option<Pos>);

enum Entries<'a> {
    Yaml(std::slice::Iter<'a, (Key, Node)>),
    Json(serde_json::map::Iter<'a>, Rest),
}

impl<'a> Entries<'a> {
    fn len(&self) -> usize {
        match self {
            Entries::Yaml(entries) => entries.len(),
            Entries::Json(entries, _) => entries.len(),
        }
    }

    fn next(&mut self) -> Option<(Name<'a>, De<'a>)> {
        Some(match self {
            Entries::Yaml(entries) => {
                let (key, value) = entries.next()?;
                (Name(&key.name, Some(key.pos)), De::Yaml(value))
            }
            Entries::Json(entries, rest) => {
                let (key, value) = entries.next()?;
                (Name(key, None), De::Json(value, *rest))
            }
        })
    }
}

struct Map<'a> {
    entries: Entries<'a>,
    value: Option<De<'a>>,
}

impl<'a> Map<'a> {
    /// The next key, with its value kept for [`Map::value`].
    fn key(&mut self) -> Option<Name<'a>> {
        let (key, value) = self.entries.next()?;
        self.value = Some(value);
        Some(key)
    }

    fn value(&mut self) -> De<'a> {
        self.value.take().expect("next_value before next_key")
    }
}

impl<'de> de::MapAccess<'de> for Map<'_> {
    type Error = Error;

    fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, Error> {
        let Some(Name(name, pos)) = self.key() else {
            return Ok(None);
        };
        at(pos, seed.deserialize(name.into_deserializer())).map(Some)
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Error> {
        let value = self.value();
        at(value.pos(), seed.deserialize(value))
    }
}

/// [`Doc::apart`]'s document: a mapping whose one field goes to `read`.
struct Apart<'a, 'r> {
    doc: De<'a>,
    name: &'static str,
    read: &'r mut dyn FnMut(Field) -> Result<(), Error>,
}

impl<'de> de::Deserializer<'de> for Apart<'_, '_> {
    type Error = Error;

    fn deserialize_any<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Error> {
        let result = match self.doc.is() {
            Is::Map(map) => v.visit_map(ApartMap {
                map,
                here: false,
                of: self.name,
                read: self.read,
            }),
            _ => Err(self.doc.json_refuses(&v)),
        };
        at(self.doc.pos(), result)
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf option unit
        unit_struct newtype_struct seq tuple tuple_struct map struct enum identifier ignored_any
    }
}

struct ApartMap<'a, 'r> {
    map: Map<'a>,
    /// The key just read is the field's.
    here: bool,
    of: &'static str,
    read: &'r mut dyn FnMut(Field) -> Result<(), Error>,
}

impl<'de> de::MapAccess<'de> for ApartMap<'_, '_> {
    type Error = Error;

    fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, Error> {
        let Some(Name(name, pos)) = self.map.key() else {
            return Ok(None);
        };
        self.here = name == self.of;
        at(pos, seed.deserialize(name.into_deserializer())).map(Some)
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Error> {
        let value = self.map.value();
        if self.here {
            at(value.pos(), (self.read)(Field(value)))?;
            return seed.deserialize(().into_deserializer());
        }
        at(value.pos(), seed.deserialize(value))
    }
}

struct Variant<'a>(Name<'a>, De<'a>);

impl<'de, 'a> de::EnumAccess<'de> for Variant<'a> {
    type Error = Error;
    type Variant = De<'a>;

    fn variant_seed<V: DeserializeSeed<'de>>(self, seed: V) -> Result<(V::Value, De<'a>), Error> {
        let Name(name, pos) = self.0;
        Ok((at(pos, seed.deserialize(name.into_deserializer()))?, self.1))
    }
}

impl<'de> de::VariantAccess<'de> for De<'_> {
    type Error = Error;

    fn unit_variant(self) -> Result<(), Error> {
        // (serde_json reads the value as a `()`: `{"plain": 5}` is no way to say `plain`.)
        if matches!(self, De::Json(_, Rest::OneWay)) {
            let why = "a name with a value under it, where the name alone is said";
            return Err(de::Error::custom(why));
        }
        match self.refuses_rest() && !self.is_null() {
            true => Err(self.json_refuses(&"unit")),
            false => Ok(()),
        }
    }

    fn newtype_variant_seed<T: DeserializeSeed<'de>>(self, seed: T) -> Result<T::Value, Error> {
        seed.deserialize(self)
    }

    fn tuple_variant<V: Visitor<'de>>(self, _: usize, v: V) -> Result<V::Value, Error> {
        if self.is_json() && !matches!(self.is(), Is::Seq(_)) {
            return Err(self.json_refuses(&"tuple variant"));
        }
        de::Deserializer::deserialize_any(self, v)
    }

    fn struct_variant<V: Visitor<'de>>(self, _: &'static [&'static str], v: V) -> Result<V::Value, Error> {
        if self.is_json() && !matches!(self.is(), Is::Map(_)) {
            return Err(self.json_refuses(&"struct variant"));
        }
        de::Deserializer::deserialize_any(self, v)
    }
}
