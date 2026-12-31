import { definePanel } from '../../contract'

export default definePanel({
  id: 'case-to-rule',
  load: () => import('./Panel'),
  status: async (subject) => (await import('./status')).status(subject),
})
