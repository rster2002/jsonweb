pub trait JwaKty {
    fn kty() -> impl AsRef<str>;
}
