fn main() {
    let boxed = Box::new(42_u32);
    std::hint::black_box(boxed);
}
