import { definePanel } from '../../contract'

export default definePanel({
  id: 'investigator',
  load: () => import('./Panel'),
  status: async (subject) => (await import('./status')).status(subject),
})
