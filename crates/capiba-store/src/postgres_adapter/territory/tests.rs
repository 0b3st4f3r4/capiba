use super::{PG_TERRITORY_ANCESTRY_SQL, PG_TERRITORY_SUBTREE_SQL};

#[test]
fn pg_territory_ctes_are_recursive_and_bounded() {
    assert!(PG_TERRITORY_SUBTREE_SQL.contains("WITH RECURSIVE territory_subtree"));
    assert!(PG_TERRITORY_ANCESTRY_SQL.contains("WITH RECURSIVE territory_ancestry"));
    assert!(PG_TERRITORY_ANCESTRY_SQL.contains("a.depth < 16"));
}
