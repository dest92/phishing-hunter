'use client';

import { useEffect, useRef, useState } from 'react';

/**
 * Keyboard-driven triage for the domain list.
 *
 * Working a queue of detections is repetitive: look, judge, set a status, move
 * on. Doing that with the mouse costs a round-trip to the pointer for every
 * row, so the list supports the vi-style bindings analysts already expect.
 *
 * Two rules keep this from becoming a nuisance:
 *  - Never swallow a keystroke that belongs to a field. If the user is typing
 *    in the notes textarea, `j` means the letter j.
 *  - Never bind a key that carries a modifier — those belong to the browser.
 */

export type TriageBindings = {
  /** Number of rows currently rendered. */
  count: number;
  /** Toggle the detail panel for the row at this index. */
  onToggle: (index: number) => void;
  /** Set the status of the row at this index, by 1-based position in the list. */
  onSetStatus: (index: number, statusIndex: number) => void;
  /** Add or remove the row at this index from the bulk selection. */
  onToggleSelect: (index: number) => void;
  /** Focus the filter field. */
  onFocusSearch: () => void;
  /** Collapse whatever is open. */
  onEscape: () => void;
};

/**
 * Input types that consume ordinary character keys. Deliberately not "every
 * <input>": a focused checkbox does nothing useful with `j`, and treating it as
 * a typing target silently killed navigation the moment you ticked a box.
 */
const TEXT_INPUT_TYPES = new Set([
  'text',
  'search',
  'password',
  'email',
  'url',
  'tel',
  'number',
  'date',
  'datetime-local',
  'month',
  'week',
  'time',
]);

/** True when the keystroke belongs to whatever the user is typing into. */
function isTypingTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  if (target.isContentEditable) return true;
  if (target.tagName === 'TEXTAREA') return true;
  // A <select> uses letter keys to jump between options.
  if (target.tagName === 'SELECT') return true;
  if (target instanceof HTMLInputElement) {
    return TEXT_INPUT_TYPES.has(target.type.toLowerCase());
  }
  return false;
}

/** Exported for testing: the guard is what keeps the bindings from being a nuisance. */
export const __isTypingTarget = isTypingTarget;

export function useKeyboardTriage(bindings: TriageBindings) {
  const [cursor, setCursor] = useState<number | null>(null);
  const [helpOpen, setHelpOpen] = useState(false);

  // The key listener is installed once, so it reads the live props and cursor
  // through refs rather than through the closure it was created with. The refs
  // are synced in an effect (never during render) so React stays happy that
  // rendering has no side effects.
  const latest = useRef(bindings);
  const cursorRef = useRef<number | null>(cursor);

  useEffect(() => {
    latest.current = bindings;
    cursorRef.current = cursor;
  });

  useEffect(() => {
    function onKeyDown(event: KeyboardEvent) {
      if (event.defaultPrevented) return;
      if (event.metaKey || event.ctrlKey || event.altKey) return;

      const { count, onToggle, onSetStatus, onToggleSelect, onFocusSearch, onEscape } =
        latest.current;

      // Escape is the one key that must work from inside a field, so that
      // blurring the notes box does not require reaching for the mouse.
      if (event.key === 'Escape') {
        if (isTypingTarget(event.target) && event.target instanceof HTMLElement) {
          event.target.blur();
          return;
        }
        setHelpOpen(false);
        onEscape();
        return;
      }

      if (isTypingTarget(event.target)) return;

      const move = (delta: number) => {
        if (count === 0) return;
        setCursor((current) => {
          if (current === null) return delta > 0 ? 0 : count - 1;
          return Math.min(count - 1, Math.max(0, current + delta));
        });
      };

      switch (event.key) {
        case 'j':
        case 'ArrowDown':
          event.preventDefault();
          move(1);
          break;
        case 'k':
        case 'ArrowUp':
          event.preventDefault();
          move(-1);
          break;
        case 'g':
          event.preventDefault();
          if (count > 0) setCursor(0);
          break;
        case 'G':
          event.preventDefault();
          if (count > 0) setCursor(count - 1);
          break;
        case 'e':
        case 'Enter':
          if (cursorRef.current !== null) {
            event.preventDefault();
            onToggle(cursorRef.current);
          }
          break;
        case 'x':
          if (cursorRef.current !== null) {
            event.preventDefault();
            onToggleSelect(cursorRef.current);
          }
          break;
        case '/':
          event.preventDefault();
          onFocusSearch();
          break;
        case '?':
          event.preventDefault();
          setHelpOpen((open) => !open);
          break;
        case '1':
        case '2':
        case '3':
        case '4':
          if (cursorRef.current !== null) {
            event.preventDefault();
            onSetStatus(cursorRef.current, Number(event.key) - 1);
          }
          break;
        default:
          break;
      }
    }

    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  // Clamp when the list shrinks under the cursor (filtering, pagination).
  const clamped = cursor === null ? null : Math.min(cursor, Math.max(0, bindings.count - 1));

  return {
    cursor: bindings.count === 0 ? null : clamped,
    setCursor,
    helpOpen,
    setHelpOpen,
  };
}
