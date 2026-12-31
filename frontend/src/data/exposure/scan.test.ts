import { describe, expect, it } from 'vitest'
import { htmlText } from './scan'

describe('the text of an HTML mail', () => {
  it('leaves tags, styles and scripts out and ends a line with a block', () => {
    expect(htmlText('<HEAD><title>x</title></HEAD><style>p{a:1}</STYLE><p>N\u00b0&nbsp;1</p><div class="a">two<br/>three</div>&#233;&amp;')).toBe('   N\u00b0 1\n two\nthree\n\u00e9&')
  })
  it('keeps what follows a letter whose lower case is longer', () => {
    expect(htmlText('\u0130\u0130<STYLE>x</STYLE>after')).toBe('\u0130\u0130 after')
  })
  it('keeps the text after a tag that never closes', () => {
    expect(htmlText('a<script>b <c')).toBe('a b <c')
  })
  it('reads a page of tags that never close in linear time', () => {
    for (const unit of ['<', '<br<', '<head>', '<style ', '</div']) {
      const t0 = performance.now()
      htmlText(unit.repeat(200_000))
      expect(performance.now() - t0).toBeLessThan(2_000)
    }
  })
})
