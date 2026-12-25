import type { Way } from '../../data/exposure/exposure'
import type { CategoryId } from '../../data/exposure/personalData'

/** What the Messages tab lists; an empty value lists all. */
export interface MessageFilter {
  mailbox: string
  way: Way | ''
  degree: 'established' | 'possible' | ''
  category: CategoryId | ''
}
export const EVERY_MESSAGE: MessageFilter = { mailbox: '', way: '', degree: '', category: '' }
