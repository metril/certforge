/** Whether an element's text is cut off. */
export const overflows = (el: Element | null) => !!el && el.scrollWidth > el.clientWidth;
