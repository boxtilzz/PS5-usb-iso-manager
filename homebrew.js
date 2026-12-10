/* PS5 Etcher - websrv homebrew launcher integration.
 * When launched from ps5-payload-websrv, jump straight to the UI. */
(function () {
  "use strict";
  var port = 50000;
  var host = window.location.hostname || "localhost";
  window.location.href = "http://" + host + ":" + port + "/";
})();
