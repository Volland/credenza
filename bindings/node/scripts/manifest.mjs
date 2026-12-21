// `node scripts/manifest.mjs [index.d.ts]`: the API manifest of the Node binding (m0-bindings task
// 5.1), read from the generated type definitions with the TypeScript compiler API and normalized
// like `uniffi-manifest`: {functions, objects, records, enums, errors}. The string enum
// `CredenzaError` (the codes a call can throw) is reported under `errors`.
import ts from 'typescript'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import path from 'node:path'

const here = path.dirname(fileURLToPath(import.meta.url))
const file = process.argv[2] ?? path.join(here, '..', 'index.d.ts')
const src = ts.createSourceFile(file, readFileSync(file, 'utf8'), ts.ScriptTarget.Latest, true)

const classes = new Set()
const interfaces = new Set()
const enumNames = new Set()
for (const s of src.statements) {
  if (ts.isClassDeclaration(s) && s.name) classes.add(s.name.text)
  if (ts.isInterfaceDeclaration(s)) interfaces.add(s.name.text)
  if (ts.isEnumDeclaration(s)) enumNames.add(s.name.text)
}

function ty (node, optional = false) {
  if (!node) return optional ? 'opt:void' : 'void'
  let t
  if (ts.isUnionTypeNode(node)) {
    const rest = node.types.filter((u) => !(u.kind === ts.SyntaxKind.UndefinedKeyword ||
      (ts.isLiteralTypeNode(u) && u.literal.kind === ts.SyntaxKind.NullKeyword)))
    t = rest.length === 1 ? ty(rest[0]) : 'union'
    return rest.length < node.types.length || optional ? `opt:${t}` : t
  }
  switch (node.kind) {
    case ts.SyntaxKind.StringKeyword: t = 'string'; break
    case ts.SyntaxKind.BooleanKeyword: t = 'bool'; break
    case ts.SyntaxKind.NumberKeyword: case ts.SyntaxKind.BigIntKeyword: t = 'int'; break
    case ts.SyntaxKind.VoidKeyword: t = 'void'; break
    case ts.SyntaxKind.TypeLiteral: t = 'callback'; break
    case ts.SyntaxKind.ArrayType: t = `seq:${ty(node.elementType)}`; break
    default:
      if (ts.isTypeReferenceNode(node)) {
        const name = node.typeName.getText(src)
        if (name === 'Buffer' || name === 'Uint8Array') t = 'bytes'
        else if (name === 'Array') t = `seq:${ty(node.typeArguments[0])}`
        else if (classes.has(name)) t = `obj:${name}`
        else if (interfaces.has(name)) t = `record:${name}`
        else if (enumNames.has(name)) t = `enum:${name}`
        else t = `ref:${name}`
      } else {
        t = `unknown:${node.getText(src)}`
      }
  }
  return optional ? `opt:${t}` : t
}

const callable = (n) => ({
  params: n.parameters.map((p) => [p.name.getText(src), ty(p.type, !!p.questionToken)]),
  returns: ty(n.type)
})

const out = { functions: {}, objects: {}, records: {}, enums: {}, errors: {} }
for (const s of src.statements) {
  if (ts.isFunctionDeclaration(s) && s.name) {
    out.functions[s.name.text] = callable(s)
  } else if (ts.isClassDeclaration(s) && s.name) {
    const o = { constructors: {}, methods: {} }
    for (const m of s.members) {
      if (!ts.isMethodDeclaration(m)) continue
      const isStatic = m.modifiers?.some((x) => x.kind === ts.SyntaxKind.StaticKeyword)
      o[isStatic ? 'constructors' : 'methods'][m.name.getText(src)] = callable(m)
    }
    out.objects[s.name.text] = o
  } else if (ts.isInterfaceDeclaration(s)) {
    out.records[s.name.text] = {
      fields: s.members.filter(ts.isPropertySignature).map((f) => [f.name.getText(src), ty(f.type, !!f.questionToken)])
    }
  } else if (ts.isEnumDeclaration(s)) {
    const variants = s.members.map((m) => m.name.getText(src))
    out[s.name.text === 'CredenzaError' ? 'errors' : 'enums'][s.name.text] = variants
  }
}
console.log(JSON.stringify(out, null, 2))
