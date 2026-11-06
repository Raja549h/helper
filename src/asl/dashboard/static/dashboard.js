/* htmx configuration for the dashboard (Group 8, item 8.8).
 *
 * Loaded after htmx.min.js and before the document finishes parsing, so these
 * values are in place when htmx initialises on DOMContentLoaded. Each one turns
 * off a feature this page does not use, and each feature is a way for htmx to
 * add code to the page that the served CSP (`default-src 'self'`) would refuse
 * to run -- a silently ignored instruction is worse than one that never exists.
 */
(function () {
    "use strict";

    // addIndicatorStyles() injects a <style> element into <head>. Under a CSP
    // without 'unsafe-inline' the browser drops it, so the request indicators
    // would be invisible AND the page would log a violation an operator reads
    // as an attack. The dashboard uses no hx-indicator elements, so the
    // stylesheet is simply not wanted.
    htmx.config.includeIndicatorStyles = false;

    // hx-on, hx-vals and any "javascript:" expression are evaluated with
    // new Function(); the templates use none of them.
    htmx.config.allowEval = false;

    // Swapped fragments are table markup. A <script> inside an approval row
    // would be agent-controlled text arriving in an operator's browser.
    htmx.config.allowScriptTags = false;
})();
