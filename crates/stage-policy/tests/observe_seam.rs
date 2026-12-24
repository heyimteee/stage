#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::path::Path;

use stage_policy::{durable_primitive_functions, durable_primitives, Repo};

struct ObserveVisitor {
    found: bool,
}

impl<'ast> syn::visit::Visit<'ast> for ObserveVisitor {
    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = node.func.as_ref() {
            let segments: Vec<String> = path
                .path
                .segments
                .iter()
                .map(|segment| segment.ident.to_string())
                .collect();
            if segments.len() >= 2
                && segments[segments.len() - 2] == "durable"
                && segments[segments.len() - 1] == "observe"
            {
                self.found = true;
            }
        }
        syn::visit::visit_expr_call(self, node);
    }
}

fn function_calls_observe(parsed: &syn::File, name: &str) -> bool {
    struct Finder<'a> {
        name: &'a str,
        found: bool,
    }
    impl<'ast> syn::visit::Visit<'ast> for Finder<'_> {
        fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
            if node.sig.ident == self.name {
                let mut visitor = ObserveVisitor { found: false };
                syn::visit::Visit::visit_block(&mut visitor, &node.block);
                if visitor.found {
                    self.found = true;
                }
            }
            syn::visit::visit_item_fn(self, node);
        }
        fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
            if node.sig.ident == self.name {
                let mut visitor = ObserveVisitor { found: false };
                syn::visit::Visit::visit_block(&mut visitor, &node.block);
                if visitor.found {
                    self.found = true;
                }
            }
            syn::visit::visit_impl_item_fn(self, node);
        }
    }
    let mut finder = Finder { name, found: false };
    syn::visit::Visit::visit_file(&mut finder, parsed);
    finder.found
}

#[test]
fn every_allowlisted_durable_primitive_calls_the_observe_seam() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("crate lives under crates/");
    let repo = Repo::load_git(root).expect("load tracked files");
    let mut missing = Vec::new();
    let mut checked = BTreeSet::new();
    let allowlist = durable_primitives(&repo);
    assert!(
        !allowlist.is_empty(),
        "no durable primitives derived from source"
    );
    for (path, function) in &allowlist {
        assert!(
            checked.insert((path.clone(), function.clone())),
            "duplicate durable primitive ({path}, {function})"
        );
        let Some(file) = repo.files.iter().find(|file| file.path == *path) else {
            missing.push(format!("{path}::{function} (file missing)"));
            continue;
        };
        let parsed =
            syn::parse_file(&file.text).unwrap_or_else(|error| panic!("parse {path}: {error}"));
        if !function_calls_observe(&parsed, function) {
            missing.push(format!("{path}::{function}"));
        }
    }
    assert!(
        missing.is_empty(),
        "declared durable primitives without durable::observe seam: {}",
        missing.join(", ")
    );
    let mut undeclared = Vec::new();
    for file in &repo.files {
        if !file.path.contains("/src/") || !file.path.starts_with("crates/") {
            continue;
        }
        if !file.text.contains("durable::observe") {
            continue;
        }
        let parsed = syn::parse_file(&file.text)
            .unwrap_or_else(|error| panic!("parse {}: {error}", file.path));
        for function in durable_primitive_functions(&parsed) {
            if !checked.contains(&(file.path.clone(), function.clone())) {
                undeclared.push(format!("{}::{function}", file.path));
            }
        }
    }
    assert!(
        undeclared.is_empty(),
        "functions observing the durable seam without primitive declaration: {}",
        undeclared.join(", ")
    );
}
