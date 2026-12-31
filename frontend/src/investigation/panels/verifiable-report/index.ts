import { definePanel } from '../../contract'

/** A report that a client, an insurer or a court checks without REMN (docs/verifiable-report.md). */
export default definePanel({
  id: 'verifiable-report',
  load: () => import('./Panel'),
  status: async (subject) => {
    const { panelStatus } = await import('./status')
    return panelStatus(subject)
  },
})
