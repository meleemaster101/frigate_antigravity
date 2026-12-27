import type { SectionConfigOverrides } from "./types";

const networking: SectionConfigOverrides = {
  base: {
    sectionDocs: "/configuration/advanced/system#network-configuration",
    fieldDocs: {
      "listen.external":
        "/configuration/advanced/system#listen-on-different-ports",
    },
    restartRequired: ["ipv6.enabled", "listen.external"],
    fieldOrder: [],
    advancedFields: [],
    uiSchema: {
      "listen.external": {
        "ui:options": {
          suppressMultiSchema: true,
          size: "sm",
        },
      },
    },
  },
};

export default networking;
