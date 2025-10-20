#[cfg(all(target_os = "windows"))]
fn main() {
    // The server will check if it has the necessary privileges
    // on start. If it doesn't, it will exit. No need for this.
    // let mut res = winres::WindowsResource::new();
    // res.set_manifest(
    //     r#"
    // <assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
    //     <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    //         <security>
    //             <requestedPrivileges>
    //                 <requestedExecutionLevel level="requireAdministrator" uiAccess="false" />
    //             </requestedPrivileges>
    //         </security>
    //     </trustInfo>
    // </assembly>
    // "#,
    // );
    // res.compile().expect("Failed to compile Windows resources");
}
#[cfg(not(target_os = "windows"))]
fn main() {
    panic!("Only windows supported at the moment.");
}
