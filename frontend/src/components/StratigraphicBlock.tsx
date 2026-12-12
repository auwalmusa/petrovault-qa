// Each horizon follows the front and right faces of the block.
const beds = [
  ["M46 117 294 182 486 112", 0.12],
  ["M46 128 C124 171 195 138 294 197 C355 190 423 131 486 121", 0.29],
  ["M46 136 C146 189 200 144 294 205 C355 198 420 139 486 129", 0.06],
  ["M46 166 C142 216 211 157 294 231 C365 223 412 165 486 154", 0.68],
  ["M46 174 C134 221 211 166 294 238 C365 233 418 168 486 164", 0.36],
  ["M46 187 C142 234 194 174 294 249 C367 246 412 185 486 178", 0.12],
  ["M46 202 C152 256 180 185 294 264 C369 263 418 191 486 193", 0.77],
  ["M46 226 C160 267 179 215 294 292 C382 284 409 217 486 216", 0.38],
  ["M46 232 C153 278 192 226 294 301 C379 292 420 230 486 222", 0.04],
  ["M46 260 C150 295 210 263 294 321 C377 303 430 249 486 250", 0.45],
  ["M46 269 C142 300 213 278 294 333 C374 312 438 259 486 257", 0.18],
] as const;

export function StratigraphicBlock() {
  return (
    <svg className="strata" viewBox="0 0 532 385" role="img" aria-label="Schematic borehole through folded sedimentary layers">
      <defs>
        <pattern id="grains" width="11" height="9" patternUnits="userSpaceOnUse">
          <path d="M2 2h.5M6 7h.5M10 4h.3" stroke="currentColor" strokeWidth="1.2" strokeLinecap="round" />
        </pattern>
        <pattern id="hatch" width="5" height="5" patternUnits="userSpaceOnUse">
          <path d="M0 5 5 0" stroke="currentColor" strokeWidth=".65" />
        </pattern>
        <clipPath id="terrain"><path d="M46 117 238 47 486 112 294 182Z" /></clipPath>
      </defs>
      <g fill="none" stroke="currentColor" strokeWidth=".8" opacity=".42">
        <path d="M12 271 331 355M257 359 521 263M14 128 274 34M206 39 519 121M46 98V310M486 92V308M294 331V376" strokeDasharray="4 4" />
        <path d="M25 117V286M18 117H38M18 286H38" />
        {Array.from({ length: 19 }, (_, i) => (
          <path key={i} d={`M25 ${String(125 + i * 8.5)}h${i % 4 ? "5" : "10"}`} />
        ))}
      </g>
      <path d="M46 117 294 182 486 112V281L294 351 46 286Z" fill="var(--color-white)" />
      {beds.map(([horizon, density], i) => {
        const bed = `${horizon}V281L294 351 46 286Z`;
        return (
          <g key={horizon}>
            <path d={bed} fill="var(--color-white)" />
            <path d={bed} fill="currentColor" fillOpacity={density} stroke="currentColor" strokeWidth=".9" />
            <path d={bed} fill={i % 3 === 2 ? "url(#grains)" : "url(#hatch)"} opacity=".57" />
          </g>
        );
      })}
      <path d="M294 182 486 112V281L294 351Z" fill="var(--color-ink)" fillOpacity=".17" stroke="currentColor" />
      <g clipPath="url(#terrain)">
        <path d="M46 117 238 47 486 112 294 182Z" fill="var(--color-canvas)" />
        <g transform="matrix(1 .262 -1 .365 238 47)" fill="none" stroke="currentColor">
          {Array.from({ length: 29 }, (_, i) => (
            <path key={i} transform={`translate(${String(i * 8)} 0)`}
              d="M-98 -18 C-140 73 20 21 -31 104 S40 131 27 214"
              opacity=".65" strokeWidth={i % 5 ? 0.8 : 1.5} />
          ))}
          {Array.from({ length: 8 }, (_, i) => (
            <path key={i} d={`M${String(i * 31)} 0v192M0 ${String(i * 24)}h248`} opacity=".28" />
          ))}
        </g>
      </g>
      <g fill="none" stroke="currentColor" strokeLinejoin="round">
        <path d="M46 117 238 47 486 112 294 182Z" strokeWidth="1.5" />
        <path d="M265 114V331" stroke="var(--color-white)" strokeWidth="6" />
        <path d="M265 114V331" strokeWidth="2.5" strokeDasharray="6 3" />
        <circle cx="265" cy="331" r="4" fill="var(--color-white)" strokeWidth="2" />
        <g stroke="var(--color-ink)" strokeWidth="1.8">
          <path d="M242 114 265 105 288 114 265 122Z" fill="var(--color-white)" />
          <path d="M249 115 261 22H269L281 115ZM256 114 264 22M274 114 266 22M257 22H273V17H257Z" />
          <path d="M250 113 278 87H253L280 113M253 87 275 65H256L278 87M256 65 272 44H259L275 65M259 44 269 22M272 44 261 22" strokeWidth="1.2" />
          <path d="M248 65H282V60H248ZM244 107H286V112H244Z" fill="var(--color-white)" />
          <path d="M261 27 204 110M269 27 330 95" strokeWidth=".85" />
        </g>
      </g>
    </svg>
  );
}
