import { definePanel } from '../../contract'

export default definePanel({
  id: 'evidence-requests',
  load: () => import('./Panel'),
  status: async (subject) => (await import('./status')).status(subject),
})
