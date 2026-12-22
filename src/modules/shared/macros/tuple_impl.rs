macro_rules! tuple_impl {
    ($x:ident) => {
        $x!(0 1);
        $x!(0 1 2);
        $x!(0 1 2 3);
        $x!(0 1 2 3 4);
        $x!(0 1 2 3 4 5);
        $x!(0 1 2 3 4 5 6);
        $x!(0 1 2 3 4 5 6 7);
        $x!(0 1 2 3 4 5 6 7 8);
        $x!(0 1 2 3 4 5 6 7 8 9);
    };
}

pub(crate) use tuple_impl;