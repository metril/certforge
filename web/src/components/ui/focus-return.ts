import * as React from "react"

// Radix returns focus to a popover's or menu's trigger when its exit animation
// ends, even if the user has since opened another one, which that focus move
// then closes. Keep focus where it went instead.

type TriggerRef = React.RefObject<HTMLElement | null>

export const TriggerContext = React.createContext<TriggerRef | null>(null)

/** The trigger's ref callback: records the node for its root and forwards it. */
export function useTriggerRef<T extends HTMLElement>(forwarded: React.ForwardedRef<T>) {
  const trigger = React.useContext(TriggerContext)
  return React.useCallback(
    (node: T | null) => {
      if (trigger) trigger.current = node
      if (typeof forwarded === "function") forwarded(node)
      else if (forwarded) forwarded.current = node
    },
    [trigger, forwarded]
  )
}

/** A content's onCloseAutoFocus: the caller's handler first, then cancel the
 * return when focus is already somewhere real. An ancestor of the trigger does
 * not count: a dialog parks focus on itself when the closing list unmounts. */
export function useCloseAutoFocus(onCloseAutoFocus?: (event: Event) => void) {
  const trigger = React.useContext(TriggerContext)
  return (event: Event) => {
    onCloseAutoFocus?.(event)
    if (event.defaultPrevented) return
    const at = document.activeElement
    if (!at || at === document.body || (trigger?.current && at.contains(trigger.current))) return
    event.preventDefault()
  }
}
