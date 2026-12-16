# unicord_dave.dll for 32-bit ARM (Windows 10 Mobile)

Built from `../unicord_dave` for Rust's tier 3 `thumbv7a-uwp-windows-msvc` target, which
needs a nightly toolchain and a standard library built from source:

```sh
rustup toolchain install nightly
rustup component add rust-src --toolchain nightly

# link against the ARM store libraries (adjust the SDK/MSVC versions to what is installed)
K="C:\Program Files (x86)\Windows Kits\10\Lib\10.0.22621.0"
M="C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\MSVC\14.44.35207\lib\arm"
export LIB="$M\store;$M;$K\um\arm;$K\ucrt\arm"

cd ../unicord_dave
cargo +nightly build --release -Z build-std=std,panic_abort --target thumbv7a-uwp-windows-msvc
```

The DLL lands in `target/thumbv7a-uwp-windows-msvc/release/`. Built with rustc 1.102.0-nightly
(2c3183f9c 2026-12-15) and tested on a Lumia 950 (Windows 10 Mobile 15254): voice connects and
the other side hears the call.
