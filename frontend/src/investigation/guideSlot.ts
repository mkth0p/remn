import { createContext } from 'react'

/** Where the area shows the guide of the open step, and its main action once the guide is out of sight. */
export const GuideSlot = createContext<{ guide: HTMLElement | null; bar: HTMLElement | null } | null>(null)
