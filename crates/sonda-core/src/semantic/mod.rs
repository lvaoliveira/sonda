//! Domain: the semantic layer (ADR-0008). Phase S1, scopes and symbols:
//! which declaration each name refers to, built per file from the syntax
//! tree. Rules use it through `Check::Semantic`.
//!
//! Built iteratively (no recursion over the tree), and bounded by the file's
//! deadline: a file that runs out of time keeps its syntactic findings and
//! loses only the semantic ones, with a warning.

mod cpp;
pub(crate) mod cpp_bytes;
pub(crate) mod cpp_const;
pub(crate) mod cpp_index;
pub(crate) mod cpp_operators;
pub(crate) mod cpp_taint;
pub(crate) mod cpp_walk;
mod cs;
pub(crate) mod cs_cfg;
pub(crate) mod cs_index;
pub(crate) mod cs_infer;
pub(crate) mod cs_taint;
pub(crate) mod dotnet;
mod go;
pub(crate) mod go_taint;
mod java;
pub(crate) mod java_index;
pub(crate) mod java_taint;
mod js;
pub(crate) mod js_taint;
mod php;
pub(crate) mod php_taint;
mod py;
pub(crate) mod py_taint;
mod rs;
pub(crate) mod rs_taint;
mod ruby;
pub(crate) mod ruby_taint;
pub(crate) mod taint;
pub(crate) mod taint_core;
pub(crate) mod taint_project;
#[cfg(test)]
mod test_model;
mod walk;

use crate::lang::Lang;
use std::collections::{HashMap, HashSet};
use std::time::Instant;
use tree_sitter::Node;

pub(crate) type ScopeId = usize;
pub(crate) type DeclId = usize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScopeKind {
    /// The file: an ES module or a script.
    Module,
    /// A function's parameters and body.
    Function,
    /// A block, loop header, `catch` or `switch` body: where `let`, `const`
    /// and `class` live.
    Block,
    /// A C# class, struct, record or interface body: its fields, properties
    /// and methods.
    Type,
}

pub(crate) struct Scope {
    pub(crate) parent: Option<ScopeId>,
    pub(crate) kind: ScopeKind,
    /// A function scope whose body (or a nested arrow's) reads `arguments`.
    pub(crate) uses_arguments: bool,
    /// Declarations by name, in source order.
    names: HashMap<String, Vec<DeclId>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeclKind {
    Var,
    Let,
    Const,
    Function,
    Class,
    Param,
    CatchParam,
    Import,
    /// TypeScript interfaces, type aliases, enums and namespaces, which
    /// merge with other declarations of the same name.
    Type,
    /// C# type members.
    Field,
    Property,
    Method,
}

pub(crate) struct Decl<'t> {
    pub(crate) name: String,
    pub(crate) kind: DeclKind,
    /// The name where it is declared.
    pub(crate) node: Node<'t>,
    pub(crate) scope: ScopeId,
    /// The scope it is written in: `scope`, except for a `var` in a block,
    /// which belongs to the function around it.
    pub(crate) block: ScopeId,
    /// The `variable_declarator` whose name is this declaration's node, for
    /// a variable declared with a plain name (`let x = ...`).
    pub(crate) declarator: Option<Node<'t>>,
    pub(crate) reads: u32,
    pub(crate) writes: u32,
    /// Declared next to a `...rest` element (`const { a, ...rest } = o`):
    /// often there only to leave `a` out of `rest`.
    pub(crate) rest_sibling: bool,
    /// The type written where it's declared, for typed languages (C#): `int`
    /// in `int x`. None when it's `var` or not written.
    pub(crate) ty: Option<Node<'t>>,
    /// Declared `static` (C# members).
    pub(crate) is_static: bool,
}

pub(crate) struct Ref<'t> {
    pub(crate) name: String,
    pub(crate) node: Node<'t>,
    pub(crate) scope: ScopeId,
    pub(crate) read: bool,
    pub(crate) write: bool,
    /// None: a global, or a name declared nowhere in the file.
    pub(crate) decl: Option<DeclId>,
}

/// A function and what its parameters declare.
pub(crate) struct Function<'t> {
    pub(crate) node: Node<'t>,
    /// The scope of its parameters and body.
    pub(crate) scope: ScopeId,
    /// Per parameter, in order, the names it declares (several when
    /// destructured, none for `this: T`).
    pub(crate) params: Vec<Vec<DeclId>>,
}

/// A function's parameter passed straight on to another file's method:
/// its position, its declaration, the call, the callee and the argument.
pub(crate) type PassedOn<'t> = (usize, DeclId, Node<'t>, taint::Callee, usize);

pub(crate) struct Model<'t> {
    pub(crate) scopes: Vec<Scope>,
    pub(crate) decls: Vec<Decl<'t>>,
    pub(crate) refs: Vec<Ref<'t>>,
    pub(crate) functions: Vec<Function<'t>>,
    /// Every `class_body`, in source order.
    pub(crate) classes: Vec<Node<'t>>,
    /// The file contains JSX, which classic React runtimes compile to
    /// `React.createElement` without naming `React`.
    pub(crate) has_jsx: bool,
    /// The file's syntax tree, for rules that look at more than names.
    pub(crate) root: Option<Node<'t>>,
    /// C#: each type declaration and the scope of its members.
    pub(crate) type_scopes: Vec<(Node<'t>, ScopeId)>,
    /// Each reference's index in `refs`, by its node's id.
    ref_index: HashMap<usize, usize>,
    /// C#: what the file declares and imports, for expression types
    /// (`cs_infer`), read on first use.
    pub(crate) cs_context: std::cell::OnceCell<Option<cs_infer::Context<'t>>>,
    /// The C# expression types `Infer::type_of` found, by node id: rules
    /// that resolve calls type the same arguments again and again.
    pub(crate) cs_types: std::cell::RefCell<std::collections::HashMap<usize, Option<cs_infer::Ty>>>,
    /// The supertypes `Infer::supertypes` found, by type.
    pub(crate) cs_supertypes:
        std::cell::RefCell<std::collections::HashMap<cs_infer::Ty, Vec<cs_infer::Ty>>>,
    /// C# taint (ADR-0027, T4): each call's other file's method, and each
    /// function's parameters passed straight on to one, which every taint
    /// rule of the file asks for alike.
    pub(crate) cs_external:
        std::cell::RefCell<std::collections::HashMap<usize, Option<taint::Callee>>>,
    pub(crate) cs_passed:
        std::cell::RefCell<std::collections::HashMap<usize, std::rc::Rc<Vec<PassedOn<'t>>>>>,
    /// Declarations a Vue component's template names (indices in `decls`):
    /// read, without a reference in the script for rules to look at.
    pub(crate) template_reads: HashSet<usize>,
}

impl<'t> Model<'t> {
    fn new() -> Self {
        Model {
            scopes: vec![Scope {
                parent: None,
                kind: ScopeKind::Module,
                uses_arguments: false,
                names: HashMap::new(),
            }],
            decls: Vec::new(),
            refs: Vec::new(),
            functions: Vec::new(),
            classes: Vec::new(),
            has_jsx: false,
            root: None,
            type_scopes: Vec::new(),
            ref_index: HashMap::new(),
            cs_context: std::cell::OnceCell::new(),
            cs_types: std::cell::RefCell::default(),
            cs_supertypes: std::cell::RefCell::default(),
            cs_external: std::cell::RefCell::default(),
            cs_passed: std::cell::RefCell::default(),
            template_reads: HashSet::new(),
        }
    }

    fn push_scope(&mut self, parent: ScopeId, kind: ScopeKind) -> ScopeId {
        self.scopes.push(Scope {
            parent: Some(parent),
            kind,
            uses_arguments: false,
            names: HashMap::new(),
        });
        self.scopes.len() - 1
    }

    /// The nearest scope at or above `scope` that `var` declarations go to:
    /// a function's, or for C# also a type's or the file's.
    pub(crate) fn function_scope(&self, mut scope: ScopeId) -> ScopeId {
        while self.scopes[scope].kind == ScopeKind::Block {
            scope = self.scopes[scope].parent.unwrap_or(0);
        }
        scope
    }

    fn declare(&mut self, scope: ScopeId, name: String, kind: DeclKind, node: Node<'t>) {
        let id = self.decls.len();
        self.scopes[scope]
            .names
            .entry(name.clone())
            .or_default()
            .push(id);
        self.decls.push(Decl {
            name,
            kind,
            node,
            scope,
            block: scope,
            declarator: None,
            reads: 0,
            writes: 0,
            rest_sibling: false,
            ty: None,
            is_static: false,
        });
    }

    /// Whether `scope` is `outer` or nested inside it.
    pub(crate) fn within(&self, mut scope: ScopeId, outer: ScopeId) -> bool {
        loop {
            if scope == outer {
                return true;
            }
            match self.scopes[scope].parent {
                Some(p) => scope = p,
                None => return false,
            }
        }
    }

    /// Every declaration of `name` made directly in `scope`, such as a C#
    /// method's overloads.
    pub(crate) fn decls_named(&self, scope: ScopeId, name: &str) -> &[DeclId] {
        self.scopes[scope]
            .names
            .get(name)
            .map_or(&[], Vec::as_slice)
    }

    /// The first declaration of `name` visible from `scope`.
    pub(crate) fn lookup(&self, mut scope: ScopeId, name: &str) -> Option<DeclId> {
        loop {
            if let Some(&first) = self.scopes[scope].names.get(name).and_then(|d| d.first()) {
                return Some(first);
            }
            scope = self.scopes[scope].parent?;
        }
    }

    /// The id of the declaration a name refers to, for a node recorded as
    /// a reference.
    pub(crate) fn decl_id_of(&self, name: Node) -> Option<DeclId> {
        self.refs[*self.ref_index.get(&name.id())?].decl
    }

    /// The declaration a name refers to, for a node recorded as a reference.
    pub(crate) fn decl_of(&self, name: Node) -> Option<&Decl<'t>> {
        let r = &self.refs[*self.ref_index.get(&name.id())?];
        r.decl.map(|d| &self.decls[d])
    }

    /// Every scope's declarations grouped by name, for redeclaration checks.
    pub(crate) fn names(&self) -> impl Iterator<Item = (ScopeId, &[DeclId])> {
        self.scopes
            .iter()
            .enumerate()
            .flat_map(|(id, s)| s.names.values().map(move |d| (id, d.as_slice())))
    }

    /// Like `resolve`, for languages whose declarations take effect where
    /// they're written (`effect`, a byte, per declaration): a reference
    /// resolves to the last declaration of its name that has taken effect
    /// before it, in the nearest scope that has one.
    fn resolve_in_order(&mut self, effect: &[usize]) {
        let mut found: Vec<Option<DeclId>> = Vec::with_capacity(self.refs.len());
        for r in &self.refs {
            let pos = r.node.start_byte();
            let mut scope = Some(r.scope);
            let mut decl = None;
            while let Some(s) = scope {
                let hit = self
                    .decls_named(s, &r.name)
                    .iter()
                    .rev()
                    .find(|&&d| effect[d] <= pos)
                    .copied();
                if hit.is_some() {
                    decl = hit;
                    break;
                }
                scope = self.scopes[s].parent;
            }
            found.push(decl);
        }
        self.ref_index = self
            .refs
            .iter()
            .enumerate()
            .map(|(i, r)| (r.node.id(), i))
            .collect::<HashMap<_, _>>();
        for (r, decl) in self.refs.iter_mut().zip(found) {
            r.decl = decl;
            if let Some(d) = decl {
                self.decls[d].reads += u32::from(r.read);
                self.decls[d].writes += u32::from(r.write);
            }
        }
    }

    /// Links each reference to the nearest declaration of its name, and
    /// counts reads and writes. Declarations are visible in their whole scope
    /// (hoisting), which is what matters for finding unused or misused ones.
    fn resolve(&mut self) {
        self.ref_index = self
            .refs
            .iter()
            .enumerate()
            .map(|(i, r)| (r.node.id(), i))
            .collect();
        // What each scope a lookup climbed through resolved the name to, so
        // the next reference stops at the first scope that knows: deeply
        // nested code would otherwise climb the whole chain per reference.
        let mut known: HashMap<(ScopeId, &str), Option<DeclId>> = HashMap::new();
        let mut climbed = Vec::new();
        let mut decls = Vec::with_capacity(self.refs.len());
        for r in &self.refs {
            let name = r.name.as_str();
            let mut scope = Some(r.scope);
            let decl = loop {
                let Some(s) = scope else { break None };
                if let Some(&decl) = known.get(&(s, name)) {
                    break decl;
                }
                climbed.push(s);
                if let Some(&first) = self.scopes[s].names.get(name).and_then(|d| d.first()) {
                    break Some(first);
                }
                scope = self.scopes[s].parent;
            };
            for s in climbed.drain(..) {
                known.insert((s, name), decl);
            }
            decls.push(decl);
        }
        for (r, decl) in self.refs.iter_mut().zip(decls) {
            r.decl = decl;
            if let Some(d) = decl {
                self.decls[d].reads += u32::from(r.read);
                self.decls[d].writes += u32::from(r.write);
            }
        }
    }
}

/// Builds the model for languages the semantic layer supports; None for
/// the others, and when `deadline` passes first.
pub(crate) fn build<'t>(
    lang: Lang,
    root: Node<'t>,
    src: &[u8],
    deadline: Instant,
) -> Option<Model<'t>> {
    match lang {
        Lang::JavaScript | Lang::TypeScript | Lang::Tsx => js::build(root, src, deadline),
        Lang::CSharp => cs::build(root, src, deadline),
        Lang::Python => py::build(root, src, deadline),
        Lang::Java => java::build(root, src, deadline),
        Lang::Rust => rs::build(root, src, deadline),
        Lang::C | Lang::Cpp => cpp::build(root, src, deadline),
        Lang::Go => go::build(root, src, deadline),
        Lang::Php => php::build(root, src, deadline),
        Lang::Ruby => ruby::build(root, src, deadline),
    }
}

/// Whether the semantic layer supports `lang` (so a `None` from `build` means
/// it ran out of time).
pub(crate) fn supports(lang: Lang) -> bool {
    matches!(
        lang,
        Lang::JavaScript
            | Lang::TypeScript
            | Lang::Tsx
            | Lang::CSharp
            | Lang::Python
            | Lang::Java
            | Lang::Rust
            | Lang::C
            | Lang::Cpp
            | Lang::Go
            | Lang::Php
            | Lang::Ruby
    )
}

/// Each file's summary under the fact `key` (ADR-0020), with the file's
/// position in the scanner's list; a file without one, or with one that
/// doesn't parse, is left out.
pub(crate) fn summaries<'f, T: serde::de::DeserializeOwned>(
    facts: impl Iterator<Item = &'f [(String, String)]>,
    key: &str,
) -> Vec<(usize, T)> {
    facts
        .enumerate()
        .filter_map(|(i, f)| {
            let (_, json) = f.iter().find(|(k, _)| k == key)?;
            serde_json::from_str(json).ok().map(|x| (i, x))
        })
        .collect()
}

impl Model<'_> {
    /// Counts a read for every declaration a Vue component's template names:
    /// the script's top-level bindings are the template's, and a component
    /// imported as `VListItem` is used as `<v-list-item>` or `<VListItem>`.
    /// Only `<script>` is parsed, so without this every import used in the
    /// template alone would read as unused.
    pub(crate) fn read_from_template(&mut self, template: &str) {
        let mut names: HashSet<String> = HashSet::new();
        let is_word = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$' | '-');
        for word in template
            .split(|c: char| !is_word(c))
            .filter(|w| !w.is_empty())
        {
            if word.contains('-') {
                // `v-list-item` is `VListItem` or `vListItem` in the script.
                let pascal: String = word
                    .split('-')
                    .filter(|part| !part.is_empty())
                    .map(capitalized)
                    .collect();
                let camel = pascal
                    .chars()
                    .next()
                    .map(|first| first.to_lowercase().chain(pascal.chars().skip(1)).collect())
                    .unwrap_or_default();
                names.insert(pascal);
                names.insert(camel);
            } else {
                names.insert(word.to_string());
            }
        }
        for (i, d) in self.decls.iter_mut().enumerate() {
            if names.contains(&d.name) {
                d.reads += 1;
                self.template_reads.insert(i);
            }
        }
    }
}

/// `word` with its first character in upper case.
fn capitalized(word: &str) -> String {
    let mut chars = word.chars();
    chars
        .next()
        .map(|first| first.to_uppercase().chain(chars).collect())
        .unwrap_or_default()
}
