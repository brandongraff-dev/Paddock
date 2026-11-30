#!/bin/sh
# Rebuilds app.js / app.css and footer/footer.{js,css} from src/. Plain concatenation, no tooling.
set -e
cd "$(dirname "$0")"
{ echo '(function(){"use strict";'; cat src/data.js src/engine.js src/page.js; echo '})();'; } > app.js
{ echo '(function(root){"use strict";'; cat src/data.js src/engine.js src/footer-wrap.js; echo '})(typeof window!=="undefined"?window:this);'; } > footer/footer.js
cat src/scene.css src/page.css > app.css
cat src/scene.css src/footer.css > footer/footer.css
