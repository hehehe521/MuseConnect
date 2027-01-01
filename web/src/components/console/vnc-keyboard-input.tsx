import { forwardRef, useRef, useState } from "react";
import { KEYSYM } from "@/lib/vnc-input";

/**
 * The real input behind a noVNC soft-keyboard bar. Tapping it raises the
 * phone keyboard (the canvas never does); typed text is forwarded at once
 * and the field cleared, so nothing typed — passwords included — stays
 * visible here. Backspace/Enter/Tab on an empty field go through as keys.
 */
export const VncKeyboardInput = forwardRef<HTMLInputElement, {
  className?: string;
  placeholder: string;
  ariaLabel: string;
  disabled?: boolean;
  onText: (text: string) => void;
  onKeysym: (keysym: number, code: string) => void;
}>(function VncKeyboardInput({ className, placeholder, ariaLabel, disabled, onText, onKeysym }, ref) {
  const [text, setText] = useState("");
  const composingRef = useRef(false);
  const suppressChangeRef = useRef("");

  return <input ref={ref} className={className} type="text"
    value={text} placeholder={placeholder}
    aria-label={ariaLabel} disabled={disabled}
    autoCapitalize="none" autoCorrect="off" autoComplete="off" spellCheck={false}
    enterKeyHint="send"
    onCompositionStart={() => { composingRef.current = true; }}
    onCompositionEnd={(event) => {
      composingRef.current = false;
      const value = event.data;
      suppressChangeRef.current = value;
      setText("");
      onText(value);
    }}
    onBeforeInput={(event) => {
      const inputType = (event.nativeEvent as InputEvent).inputType;
      if (composingRef.current) return;
      if (inputType === "deleteContentBackward" && !text) {
        event.preventDefault();
        onKeysym(KEYSYM.backspace, "Backspace");
      } else if (inputType === "insertLineBreak" || inputType === "insertParagraph") {
        event.preventDefault();
        onKeysym(KEYSYM.enter, "Enter");
      }
    }}
    onKeyDown={(event) => {
      if (composingRef.current) return;
      if (event.key === "Backspace" && !text) {
        event.preventDefault();
        onKeysym(KEYSYM.backspace, "Backspace");
      } else if (event.key === "Enter") {
        event.preventDefault();
        onKeysym(KEYSYM.enter, "Enter");
      } else if (event.key === "Tab") {
        event.preventDefault();
        onKeysym(KEYSYM.tab, "Tab");
      }
    }}
    onChange={(event) => {
      const value = event.target.value;
      if (composingRef.current) {
        setText(value);
        return;
      }
      if (suppressChangeRef.current && value === suppressChangeRef.current) {
        suppressChangeRef.current = "";
        setText("");
        return;
      }
      suppressChangeRef.current = "";
      setText("");
      onText(value);
    }} />;
});
