//! The named graph of each statement's sync part (`m3-part-graphs`): every statement is a member
//! of exactly one graph, so a graph-filtered export reaches all of it.

use tiramemsu::{AssertOpts, Asserted, IntoObject, Tx, Valid};

use crate::graph::iri;

/// The graph of system protocol records, grants, DID versions and relay settings.
pub const SYSTEM_GRAPH: &str = "urn:cz:part:system";
/// The graph of receipts and their item metadata.
pub const RECEIPT_GRAPH: &str = "urn:cz:part:receipt";

const RECORD_PREFIX: &str = "urn:cz:record:";
const ITEM_PREFIX: &str = "urn:cz:item:";

/// Which graph a statement is written into.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartGraph<'a> {
    /// `urn:cz:part:system`.
    System,
    /// `urn:cz:part:receipt`.
    Receipt,
    /// The item metadata of the item with this IRI: `urn:cz:item:<cid>` for a record, the receipt
    /// graph for a receipt.
    ItemOf(&'a str),
}

impl PartGraph<'_> {
    /// The IRI of the graph.
    #[must_use]
    pub fn iri(&self) -> String {
        match self {
            PartGraph::System => SYSTEM_GRAPH.to_owned(),
            PartGraph::Receipt => RECEIPT_GRAPH.to_owned(),
            PartGraph::ItemOf(item) => item.strip_prefix(RECORD_PREFIX).map_or_else(
                || RECEIPT_GRAPH.to_owned(),
                |cid| format!("{ITEM_PREFIX}{cid}"),
            ),
        }
    }
}

/// The IRI of an item node `v`, for [`PartGraph::ItemOf`] (empty for a non-IRI, which has no item).
#[must_use]
pub fn item_iri(v: &tiramemsu::Value) -> String {
    match v {
        tiramemsu::Value::Iri(i) => i.to_string(),
        _ => String::new(),
    }
}

/// `Tx` writes that join the statement to its part graph in the same transaction.
pub trait AssertIn {
    /// Asserts `(s, p, o)` valid over `valid` and adds it to `part`'s graph.
    ///
    /// # Errors
    ///
    /// Whatever the assert or the membership write returns.
    fn assert_in(
        &mut self,
        part: PartGraph<'_>,
        s: impl IntoObject,
        p: impl IntoObject,
        o: impl IntoObject,
        valid: Valid,
    ) -> tiramemsu::Result<Asserted>;

    /// Creates `(s, p, o)` valid over `valid` (always a new statement) and adds it to `part`'s graph.
    ///
    /// # Errors
    ///
    /// Whatever the create or the membership write returns.
    fn create_in(
        &mut self,
        part: PartGraph<'_>,
        s: impl IntoObject,
        p: impl IntoObject,
        o: impl IntoObject,
        valid: Valid,
    ) -> tiramemsu::Result<tiramemsu::Eid>;
}

impl AssertIn for Tx<'_> {
    fn assert_in(
        &mut self,
        part: PartGraph<'_>,
        s: impl IntoObject,
        p: impl IntoObject,
        o: impl IntoObject,
        valid: Valid,
    ) -> tiramemsu::Result<Asserted> {
        let done = self.assert(s, p, o, valid)?;
        self.add_to_graph(
            done.eid(),
            iri(&part.iri()),
            AssertOpts {
                valid,
                ..AssertOpts::default()
            },
        )?;
        Ok(done)
    }

    fn create_in(
        &mut self,
        part: PartGraph<'_>,
        s: impl IntoObject,
        p: impl IntoObject,
        o: impl IntoObject,
        valid: Valid,
    ) -> tiramemsu::Result<tiramemsu::Eid> {
        let eid = self.create(s, p, o, valid)?;
        self.add_to_graph(
            eid,
            iri(&part.iri()),
            AssertOpts {
                valid,
                ..AssertOpts::default()
            },
        )?;
        Ok(eid)
    }
}
