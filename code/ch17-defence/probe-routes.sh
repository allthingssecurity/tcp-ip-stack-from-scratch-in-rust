#!/bin/sh
# Chapter 17: what Ubuntu's Rust toolchain can do for fuzzing.
#  1. the toolchain, and which sanitizer runtimes its sysroot ships;
#  2. -Z sanitizer=address with RUSTC_BOOTSTRAP=1 on a program with a
#     heap overflow in unsafe code: rustc's own runtime, then clang's
#     (-Z external-clangrt plus libclang_rt.asan from clang 18);
#  3. libfuzzer-sys built with g++ and with clang++ (no -Z flags at all);
#  4. cargo-fuzz itself, installed into a scratch folder, with its
#     default address sanitizer and with --sanitizer none.
# Run on tcp2 (e2-standard-2); clang comes from inside-xdp-setup.sh.
cd "$(dirname "$0")"
W=$(mktemp -d)
echo "== 1: toolchain"
rustc -vV | grep -E "^(rustc|LLVM)"
cargo -V
SYS=$(rustc --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/lib
echo "sanitizer runtimes in the sysroot: $(ls $SYS | grep -c _rt)"
ls $SYS | grep _rt || true
CLANGRT=/usr/lib/llvm-18/lib/clang/18/lib/linux
ls $CLANGRT 2>/dev/null | grep -E "asan-x86_64.a$|fuzzer-x86_64.a$" ||
  echo "no clang runtime (install clang)"
g++ --version | head -1; clang++ --version 2>/dev/null | head -1

echo "== 2: -Z sanitizer=address"
cat > $W/oob.rs <<'EOF'
fn main() {
    let v = vec![1u8; 8];
    let p = v.as_ptr();
    // An out-of-bounds read that safe Rust would never compile.
    let x = unsafe { *p.add(std::hint::black_box(8)) };
    println!("read {x}");
}
EOF
echo "-- rustc's own runtime"
RUSTC_BOOTSTRAP=1 rustc -Zsanitizer=address -o $W/oob1 $W/oob.rs 2>&1 |
  head -4
echo "-- clang 18's runtime"
RUSTC_BOOTSTRAP=1 rustc -Zsanitizer=address -Zexternal-clangrt \
  -C link-arg=-Wl,--whole-archive \
  -C link-arg=$CLANGRT/libclang_rt.asan-x86_64.a \
  -C link-arg=-Wl,--no-whole-archive -C link-arg=-ldl -C link-arg=-lpthread \
  -o $W/oob2 $W/oob.rs 2>&1 | head -4
[ -x $W/oob2 ] && $W/oob2 2>&1 | grep -E "ERROR|READ of|read [0-9]" | head -3
echo "-- without a sanitizer"
rustc -o $W/oob3 $W/oob.rs && $W/oob3

echo "== 3: libfuzzer-sys (stable -C flags only)"
for cxx in g++ clang++; do
  rm -rf $W/lf; cp -r ../rnet/fuzz/libfuzzer $W/lf; rm -rf $W/lf/target
  sed -i "s#path = \"../targets\"#path = \"$PWD/../rnet/fuzz/targets\"#" \
    $W/lf/Cargo.toml
  sed -i "s#\$PWD/../sancov-rustc.sh#$PWD/../rnet/fuzz/sancov-rustc.sh#" \
    $W/lf/build.sh
  echo "-- CXX=$cxx"
  ( cd $W/lf && CXX=$cxx /usr/bin/time -f "%e s, %M KB peak" sh build.sh \
    2>&1 | tail -2 )
done

echo "== 4: cargo-fuzz 0.13 (scratch install, not on PATH)"
cargo install -q --locked --root $W/cf cargo-fuzz@0.13.2 2>&1 | tail -2
$W/cf/bin/cargo-fuzz --version
mkdir -p $W/proj && cd $W/proj && cargo new -q --lib demo && cd demo
$W/cf/bin/cargo-fuzz init 2>&1 | tail -1
echo "-- default (address sanitizer), RUSTC_BOOTSTRAP unset"
$W/cf/bin/cargo-fuzz build 2>&1 | grep -E "error|nightly|Finished" | head -3
echo "-- default (address sanitizer), RUSTC_BOOTSTRAP=1"
RUSTC_BOOTSTRAP=1 $W/cf/bin/cargo-fuzz build 2>&1 |
  grep -E "^error|sanitizer|Finished" | head -3
echo "-- --sanitizer none, RUSTC_BOOTSTRAP unset"
$W/cf/bin/cargo-fuzz build -s none 2>&1 | grep -E "error|Finished" | head -3
ls fuzz/target/x86_64-unknown-linux-gnu/release/fuzz_target_1 2>&1
rm -rf $W
