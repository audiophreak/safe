// SAFE test harness for the FIRST CVSS v4.0 reference implementation (cvss-v4-calculator).
// Runs under the JavaScriptCore shell inside a deny-by-default Seatbelt sandbox (no network,
// no file writes). The FIRST files are loaded unmodified; this harness only builds the
// `cvssSelected` object from a vector string and prints the reference results.
// It never uses SAFE code: its answers are the independent expected values for SAFE's tests.
//
// Usage (jsc): jsc harness.js -- <dir with FIRST js files> <corpus file>
// Output per corpus line: vector \t macrovector \t score \t raw (value passed to Math.round / 10)
var args = (typeof arguments !== "undefined") ? arguments : scriptArgs;
var dir = args[0], corpusPath = args[1];
load(dir + "/cvss_lookup.js");
load(dir + "/max_composed.js");
load(dir + "/max_severity.js");
load(dir + "/cvss_score.js");

// Metric names per the CVSS v4.0 specification, section 7 (vector string). Every metric that is
// absent from a vector is "X" (Not Defined), exactly as the FIRST calculator initialises it.
var METRICS = ["AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA",
  "E", "CR", "IR", "AR", "MAV", "MAC", "MAT", "MPR", "MUI", "MVC", "MVI", "MVA", "MSC", "MSI", "MSA",
  "S", "AU", "R", "V", "RE", "U"];

// The reference assigns undeclared globals (e.g. `selected`, `value`), so everything the harness
// needs lives in a private function scope that those assignments cannot overwrite.
var SAFE_HARNESS_STATE = { lastRaw: null };
(function () {
  var realRound = Math.round;
  Math.round = function (x) { SAFE_HARNESS_STATE.lastRaw = x; return realRound(x); };

  function harnessSelection(vector) {
    var out = {};
    for (var i = 0; i < METRICS.length; i++) out[METRICS[i]] = "X";
    var parts = vector.split("/");
    for (var j = 1; j < parts.length; j++) {
      var kv = parts[j].split(":");
      out[kv[0]] = kv[1];
    }
    return out;
  }

  var lines = read(corpusPath).split("\n");
  for (var k = 0; k < lines.length; k++) {
    var vec = lines[k];
    if (!vec) continue;
    var sel = harnessSelection(vec);
    var mvec = macroVector(sel);
    SAFE_HARNESS_STATE.lastRaw = null;
    var result = cvss_score(sel, cvssLookup_global, maxSeverity, mvec);
    var raw = SAFE_HARNESS_STATE.lastRaw;
    print(vec + "\t" + mvec + "\t" + result.toFixed(1) + "\t" + (raw === null ? "" : (raw / 10)));
  }
})();
