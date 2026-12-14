// Pixel mountain range drawn as stepped SVG paths (original art, no assets).

function steps(heights: number[], step: number, base: number): string {
  let d = `M0 ${base}`;
  heights.forEach((h, i) => {
    d += ` V${base - h} H${(i + 1) * step}`;
  });
  return `${d} V${base} Z`;
}

const FAR = [6, 8, 11, 14, 17, 15, 12, 14, 18, 22, 25, 23, 19, 16, 13, 15, 18, 21, 19, 15, 12, 10, 13, 16, 20, 24, 27, 25, 21, 17, 14, 11, 9, 12, 15, 13, 10, 8, 7, 9];
const NEAR = [4, 5, 7, 9, 8, 6, 7, 10, 13, 15, 12, 9, 7, 6, 8, 11, 14, 17, 19, 16, 12, 9, 7, 6, 5, 7, 9, 12, 10, 8, 6, 8, 11, 13, 11, 8, 6, 5, 4, 5];

export default function Mountains() {
  return (
    <svg className="mountains" viewBox="0 0 320 40" preserveAspectRatio="none" shapeRendering="crispEdges" aria-hidden>
      <path d={steps(FAR, 8, 40)} fill="#2b2160" />
      <path d={steps(NEAR, 8, 40)} fill="#3a2a78" />
    </svg>
  );
}
