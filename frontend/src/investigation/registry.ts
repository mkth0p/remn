import { PANEL_IDS, type Panel, type PanelId } from './contract'

const found = import.meta.glob<{ default: Panel }>('./panels/*/index.ts', { eager: true })

/** The panels of these modules, in the order of PANEL_IDS; a panel of another name is a mistake in the build. */
export function inOrder(modules: { default: Panel }[]): Panel[] {
  const all = modules.map((m) => m.default)
  for (const p of all) if (!PANEL_IDS.includes(p.id)) throw new Error(`unknown Investigation panel "${p.id}"`)
  return PANEL_IDS.flatMap((id) => all.filter((p) => p.id === id).slice(0, 1))
}

export const PANELS: Panel[] = inOrder(Object.values(found))

/** What the area calls each panel, and the group of the list it stands in. */
export const PANEL_TEXT: Record<PanelId, { title: string; about: string; group: 'Establish' | 'Prevent' | 'Hand over' }> = {
  investigator: { title: 'Explanations', about: 'Rival explanations of the records, and what contradicts each', group: 'Establish' },
  'evidence-requests': { title: 'Missing evidence', about: 'What the case cannot answer, and read-only scripts that collect it', group: 'Establish' },
  'attacker-memory': { title: 'Earlier cases', about: 'Infrastructure and methods already seen in another case', group: 'Establish' },
  'control-replay': { title: 'Controls', about: 'Which steps a control would have stopped', group: 'Prevent' },
  'case-to-rule': { title: 'Detection rule', about: 'A rule proposed from the confirmed attack, with its test', group: 'Prevent' },
  'verifiable-report': { title: 'Signed report', about: 'A file others can check without REMN', group: 'Hand over' },
}
