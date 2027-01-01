// Shared soft-keyboard input for noVNC screens (VM 画面 and the embedded
// browser-login window). iOS Safari never raises the keyboard for the noVNC
// canvas, so a real input is focused inside the tap gesture and what is
// typed there is forwarded here: printable ASCII goes key-by-key through
// RFB, anything else (Chinese etc.) rides the clipboard channel and is
// pasted with Ctrl+V, because RFB keysyms cannot carry it reliably.

// X11 keysyms for the keys the soft-keyboard bar sends directly. Printable
// Latin-1 characters use their code point as the keysym.
export const KEYSYM = { backspace: 0xff08, tab: 0xff09, enter: 0xff0d, controlL: 0xffe3 };

const PUNCT_CODES: Record<string, string> = {
  " ": "Space", "-": "Minus", "_": "Minus", "=": "Equal", "+": "Equal",
  "[": "BracketLeft", "{": "BracketLeft", "]": "BracketRight", "}": "BracketRight",
  "\\": "Backslash", "|": "Backslash", ";": "Semicolon", ":": "Semicolon",
  "'": "Quote", '"': "Quote", "`": "Backquote", "~": "Backquote",
  ",": "Comma", "<": "Comma", ".": "Period", ">": "Period", "/": "Slash", "?": "Slash",
  "!": "Digit1", "@": "Digit2", "#": "Digit3", "$": "Digit4", "%": "Digit5",
  "^": "Digit6", "&": "Digit7", "*": "Digit8", "(": "Digit9", ")": "Digit0",
};

export function keyCodeFor(char: string): string {
  if (/^[a-zA-Z]$/.test(char)) return `Key${char.toUpperCase()}`;
  if (/^[0-9]$/.test(char)) return `Digit${char}`;
  return PUNCT_CODES[char] ?? "";
}

export type VncTextAction =
  | { type: "key"; keysym: number; code: string }
  | { type: "paste"; text: string };

/** Split typed text into per-key sends and clipboard-paste runs. */
export function planVncText(text: string): VncTextAction[] {
  const actions: VncTextAction[] = [];
  let pasteRun = "";
  const flushPaste = () => {
    if (!pasteRun) return;
    actions.push({ type: "paste", text: pasteRun });
    pasteRun = "";
  };
  for (const char of text) {
    const code = char.codePointAt(0) ?? 0;
    if (char === "\n" || char === "\r") {
      flushPaste();
      actions.push({ type: "key", keysym: KEYSYM.enter, code: "Enter" });
    } else if (char === "\t") {
      flushPaste();
      actions.push({ type: "key", keysym: KEYSYM.tab, code: "Tab" });
    } else if (code >= 0x20 && code <= 0x7e) {
      flushPaste();
      actions.push({ type: "key", keysym: code, code: keyCodeFor(char) });
    } else {
      pasteRun += char;
    }
  }
  flushPaste();
  return actions;
}

export interface VncKeySender {
  sendKey(keysym: number, code: string | null, down?: boolean): void;
}

/**
 * Send typed text to a noVNC client. `pasteRun` must put the text on the
 * remote clipboard (VM clipboard API, or RFB clipboardPasteFrom for the
 * login window); Ctrl+V is sent here once it resolves.
 */
export async function sendVncText(
  client: VncKeySender,
  text: string,
  pasteRun: (run: string) => Promise<void>,
): Promise<void> {
  for (const action of planVncText(text)) {
    if (action.type === "key") {
      client.sendKey(action.keysym, action.code || null);
    } else {
      await pasteRun(action.text);
      await new Promise((resolve) => window.setTimeout(resolve, 80));
      client.sendKey(KEYSYM.controlL, "ControlLeft", true);
      client.sendKey(0x76, "KeyV");
      client.sendKey(KEYSYM.controlL, "ControlLeft", false);
    }
  }
}
