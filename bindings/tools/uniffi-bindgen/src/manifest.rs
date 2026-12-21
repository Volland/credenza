//! `uniffi-manifest <library>`: the API manifest of a UniFFI library (m0-bindings task 5.1), read
//! from the metadata UniFFI embeds in it, normalized for `scripts/api-manifest` and
//! `scripts/secret-surface`:
//!
//! `{functions, objects, records, enums, errors, callbacks}`, every callable as
//! `{"params": [[name, type]], "returns": type}`. Types are `string`, `bool`, `int`, `float`,
//! `bytes`, `void`, `obj:<Name>`, `record:<Name>`, `enum:<Name>`, `callback`, `opt:<type>`,
//! `seq:<type>` and `map:<key>,<value>`.
use serde_json::{Map, Value, json};
use uniffi_meta::{FnParamMetadata, Metadata, ObjectImpl, Type};

fn ty(t: &Type) -> String {
    match t {
        Type::UInt8 | Type::Int8 | Type::UInt16 | Type::Int16 | Type::UInt32 | Type::Int32 | Type::UInt64 | Type::Int64 => {
            "int".into()
        }
        Type::Float32 | Type::Float64 => "float".into(),
        Type::Boolean => "bool".into(),
        Type::String => "string".into(),
        Type::Bytes => "bytes".into(),
        Type::Timestamp => "timestamp".into(),
        Type::Duration => "duration".into(),
        Type::Object { imp: ObjectImpl::Trait(_), .. } | Type::CallbackInterface { .. } => "callback".into(),
        Type::Object { name, .. } => format!("obj:{name}"),
        Type::Record { name, .. } => format!("record:{name}"),
        Type::Enum { name, .. } => format!("enum:{name}"),
        Type::Box { inner_type } => ty(inner_type),
        Type::Optional { inner_type } => format!("opt:{}", ty(inner_type)),
        Type::Sequence { inner_type } | Type::Set { inner_type } => format!("seq:{}", ty(inner_type)),
        Type::Map { key_type, value_type } => format!("map:{},{}", ty(key_type), ty(value_type)),
        Type::Custom { builtin, .. } => ty(builtin),
    }
}

fn callable(inputs: &[FnParamMetadata], ret: Option<&Type>) -> Value {
    let params: Vec<Value> = inputs.iter().map(|p| json!([p.name, ty(&p.ty)])).collect();
    json!({ "params": params, "returns": ret.map_or_else(|| "void".to_owned(), ty) })
}

fn entry<'a>(map: &'a mut Map<String, Value>, name: &str) -> &'a mut Map<String, Value> {
    map.entry(name.to_owned())
        .or_insert_with(|| json!({ "constructors": {}, "methods": {} }))
        .as_object_mut()
        .expect("object entry")
}

fn main() -> anyhow::Result<()> {
    let lib = std::env::args().nth(1).ok_or_else(|| anyhow::anyhow!("usage: uniffi-manifest <library>"))?;
    let metadata = uniffi_bindgen::macro_metadata::extract_from_library(camino::Utf8Path::new(&lib))?;
    let (mut functions, mut objects, mut records, mut enums, mut errors, mut callbacks) =
        (Map::new(), Map::new(), Map::new(), Map::new(), Map::new(), Map::new());
    let mut traits = std::collections::BTreeSet::new();
    for m in &metadata {
        if let Metadata::Object(o) = m {
            if matches!(o.imp, ObjectImpl::Trait(_)) {
                traits.insert(o.name.clone());
            }
        }
    }
    for m in metadata {
        match m {
            Metadata::Func(f) => {
                functions.insert(f.name.clone(), callable(&f.inputs, f.return_type.as_ref()));
            }
            Metadata::Object(o) if !traits.contains(&o.name) => {
                entry(&mut objects, &o.name);
            }
            Metadata::Constructor(c) => {
                let ret = Type::Object { module_path: c.module_path.clone(), name: c.self_name.clone(), imp: ObjectImpl::Struct };
                entry(&mut objects, &c.self_name)["constructors"]
                    .as_object_mut()
                    .expect("map")
                    .insert(c.name.clone(), callable(&c.inputs, Some(&ret)));
            }
            Metadata::Method(mm) => {
                entry(&mut objects, &mm.self_name)["methods"]
                    .as_object_mut()
                    .expect("map")
                    .insert(mm.name.clone(), callable(&mm.inputs, mm.return_type.as_ref()));
            }
            Metadata::TraitMethod(t) => {
                callbacks
                    .entry(t.trait_name.clone())
                    .or_insert_with(|| json!({}))
                    .as_object_mut()
                    .expect("map")
                    .insert(t.name.clone(), callable(&t.inputs, t.return_type.as_ref()));
            }
            Metadata::Record(r) => {
                let fields: Vec<Value> = r.fields.iter().map(|f| json!([f.name, ty(&f.ty)])).collect();
                records.insert(r.name.clone(), json!({ "fields": fields }));
            }
            Metadata::Enum(e) => {
                let variants: Vec<Value> = e.variants.iter().map(|v| json!(v.name)).collect();
                match e.shape {
                    uniffi_meta::EnumShape::Error { .. } => errors.insert(e.name.clone(), json!(variants)),
                    uniffi_meta::EnumShape::Enum => enums.insert(e.name.clone(), json!(variants)),
                };
            }
            _ => {}
        }
    }
    let out = json!({
        "functions": functions, "objects": objects, "records": records,
        "enums": enums, "errors": errors, "callbacks": callbacks,
    });
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}
