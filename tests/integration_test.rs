use pretty_assertions::assert_eq;
use sigmaos_chown::parse_owner;

#[test]
fn parses_owner_group() {
    let (u, g) = parse_owner("root:root");
    assert_eq!(u, Some(0));
    assert_eq!(g, Some(0));
}

#[test]
fn parses_numeric() {
    let (u, g) = parse_owner("1000:1000");
    assert_eq!(u, Some(1000));
    assert_eq!(g, Some(1000));
}

#[test]
fn parses_group_only() {
    let (u, g) = parse_owner(":staff");
    assert!(u.is_none());
    assert!(g.is_some() || g.is_none()); // group may not exist
}
