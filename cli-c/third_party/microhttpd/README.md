# Vendored libmicrohttpd public header

`microhttpd.h` is the public header from GNU libmicrohttpd 0.9.75
(LGPL-2.1-or-later; see the license notice inside the header).

It is vendored only so IDEs/clangd (including remote build sandboxes that do
not expose host `/usr/include`) can index and resolve `<microhttpd.h>`.
The build still links against the system `libmicrohttpd` library installed by
the developer/Docker image.
