# CURVE key generator for the browser

`public/index.html` is a web page that does the same as the `curve_keygen` tool.
It generates CURVE and CURVE2 keys in the browser. It is one file, which does
not load or send anything, and also works offline.

The file is generated. To change it, edit the files in `src` and then run:

    npm ci --ignore-scripts
    npm test
    npm run build

This prints the SHA-256 hash of the file. The dependencies are pinned, so the
result is always the same, and CI checks that it matches the committed file.
