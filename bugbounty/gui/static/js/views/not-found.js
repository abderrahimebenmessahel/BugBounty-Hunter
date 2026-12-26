/** views/not-found.js — the 404 screen for unknown routes. */

import * as c from "../components.js";

export default {
  title: "Not found",

  render(container, params) {
    container.innerHTML = "";
    container.append(c.pageHead("Unknown screen", "The location does not map to a registered view."));
    container.append(c.empty("Route not registered",
      `“${params.path || ""}” is not a screen this console knows about. The router maps locations to views explicitly; there is no catch-all that could render the wrong data under a plausible-looking URL.`,
      {action: c.button("Back to Mission Control", {onClick: () => { window.location.hash = "#/"; }})}));
  },
};
