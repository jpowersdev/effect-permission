// Expressive Code syntax themes harmonized with effect-permission's obsidian, emerald,
// zinc, and muted rose palette (soft contrast in both dark and light modes).

export const vaultDark = {
  "name": "effect-permission-dark",
  "type": "dark",
  "colors": {
    "editor.background": "#161a22",
    "editor.foreground": "#d8dce3",
    "terminal.background": "#161a22",
    "terminal.foreground": "#d8dce3",
    "editorGroupHeader.tabsBackground": "#12161d",
    "tab.activeBackground": "#161a22",
    "tab.activeForeground": "#e6e9ef",
    "tab.activeBorderTop": "#10b981",
    "titleBar.activeBackground": "#12161d",
    "titleBar.activeForeground": "#8f96a3",
    "panel.border": "#242a35",
    "editor.lineHighlightBackground": "#1c222d",
    "editor.selectionBackground": "#10b98133"
  },
  "tokenColors": [
    {
      "scope": ["comment", "punctuation.definition.comment", "string.comment"],
      "settings": { "foreground": "#6c7585" }
    },
    {
      "scope": ["keyword", "storage", "storage.type"],
      "settings": { "foreground": "#f47286" }
    },
    {
      "scope": [
        "keyword.operator.assignment",
        "keyword.operator.comparison",
        "keyword.operator.relational",
        "keyword.operator.logical",
        "keyword.operator.arithmetic",
        "keyword.generator.asterisk",
        "storage.type.function.arrow"
      ],
      "settings": { "foreground": "#89c4f4" }
    },
    {
      "scope": ["string", "string punctuation.section.embedded source"],
      "settings": { "foreground": "#6ee7b7" }
    },
    {
      "scope": ["string constant.character.escape", "source.regexp", "string.regexp"],
      "settings": { "foreground": "#34d399" }
    },
    {
      "scope": [
        "constant",
        "entity.name.constant",
        "variable.other.constant",
        "variable.other.enummember",
        "variable.language"
      ],
      "settings": { "foreground": "#7dd3fc" }
    },
    {
      "scope": ["entity.name.type", "entity.name.class", "support.type", "support.class"],
      "settings": { "foreground": "#e8c07d" }
    },
    {
      "scope": ["entity.name.function", "support.function"],
      "settings": { "foreground": "#c4b5fd" }
    },
    {
      "scope": ["entity.name.tag", "support.class.component"],
      "settings": { "foreground": "#34d399" }
    },
    {
      "scope": [
        "meta.property-name",
        "meta.object-literal.key",
        "variable.other.property",
        "variable.other.object.property",
        "support.type.property-name.json"
      ],
      "settings": { "foreground": "#93c5fd" }
    },
    {
      "scope": ["variable", "variable.other.readwrite.alias", "variable.other.object"],
      "settings": { "foreground": "#e2e6ee" }
    },
    {
      "scope": ["variable.parameter", "meta.object.member"],
      "settings": { "foreground": "#d4d8e0" }
    },
    {
      "scope": ["punctuation", "meta.brace"],
      "settings": { "foreground": "#9aa3b2" }
    },
    {
      "scope": ["markup.inserted"],
      "settings": { "foreground": "#34d399" }
    },
    {
      "scope": ["markup.deleted"],
      "settings": { "foreground": "#fb7185" }
    },
    {
      "scope": ["markup.heading"],
      "settings": { "fontStyle": "bold", "foreground": "#34d399" }
    },
    {
      "scope": ["invalid", "message.error"],
      "settings": { "fontStyle": "italic", "foreground": "#fb7185" }
    }
  ]
}

export const vaultLight = {
  "name": "effect-permission-light",
  "type": "light",
  "colors": {
    "editor.background": "#e9edf3",
    "editor.foreground": "#242933",
    "terminal.background": "#e9edf3",
    "terminal.foreground": "#242933",
    "editorGroupHeader.tabsBackground": "#dfe4ec",
    "tab.activeBackground": "#e9edf3",
    "tab.activeForeground": "#18181b",
    "tab.activeBorderTop": "#059669",
    "titleBar.activeBackground": "#dfe4ec",
    "titleBar.activeForeground": "#525866",
    "panel.border": "#cfd6e1",
    "editor.lineHighlightBackground": "#e1e6ee",
    "editor.selectionBackground": "#05966926"
  },
  "tokenColors": [
    {
      "scope": ["comment", "punctuation.definition.comment", "string.comment"],
      "settings": { "foreground": "#6b7382" }
    },
    {
      "scope": ["keyword", "storage", "storage.type"],
      "settings": { "foreground": "#be123c" }
    },
    {
      "scope": [
        "keyword.operator.assignment",
        "keyword.operator.comparison",
        "keyword.operator.relational",
        "keyword.operator.logical",
        "keyword.operator.arithmetic",
        "keyword.generator.asterisk",
        "storage.type.function.arrow"
      ],
      "settings": { "foreground": "#0369a1" }
    },
    {
      "scope": ["string", "string punctuation.section.embedded source"],
      "settings": { "foreground": "#047857" }
    },
    {
      "scope": ["string constant.character.escape", "source.regexp", "string.regexp"],
      "settings": { "foreground": "#065f46" }
    },
    {
      "scope": [
        "constant",
        "entity.name.constant",
        "variable.other.constant",
        "variable.other.enummember",
        "variable.language"
      ],
      "settings": { "foreground": "#0369a1" }
    },
    {
      "scope": ["entity.name.type", "entity.name.class", "support.type", "support.class"],
      "settings": { "foreground": "#9a5b13" }
    },
    {
      "scope": ["entity.name.function", "support.function"],
      "settings": { "foreground": "#6d28d9" }
    },
    {
      "scope": ["entity.name.tag", "support.class.component"],
      "settings": { "foreground": "#047857" }
    },
    {
      "scope": [
        "meta.property-name",
        "meta.object-literal.key",
        "variable.other.property",
        "variable.other.object.property",
        "support.type.property-name.json"
      ],
      "settings": { "foreground": "#1d4ed8" }
    },
    {
      "scope": ["variable", "variable.other.readwrite.alias", "variable.other.object"],
      "settings": { "foreground": "#1f242d" }
    },
    {
      "scope": ["variable.parameter", "meta.object.member"],
      "settings": { "foreground": "#2e3542" }
    },
    {
      "scope": ["punctuation", "meta.brace"],
      "settings": { "foreground": "#5b6473" }
    },
    {
      "scope": ["markup.inserted"],
      "settings": { "foreground": "#047857" }
    },
    {
      "scope": ["markup.deleted"],
      "settings": { "foreground": "#be123c" }
    },
    {
      "scope": ["markup.heading"],
      "settings": { "fontStyle": "bold", "foreground": "#047857" }
    },
    {
      "scope": ["invalid", "message.error"],
      "settings": { "fontStyle": "italic", "foreground": "#be123c" }
    }
  ]
}
