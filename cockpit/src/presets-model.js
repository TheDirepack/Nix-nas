// The presets whose text has every word of the search.
export function matchingPresets(presets, search) {
  const words = search.toLowerCase().split(/\s+/).filter(Boolean);
  return presets.filter((preset) => {
    const text = [preset.id, preset.name, preset.description, preset.category]
      .join(" ")
      .toLowerCase();
    return words.every((word) => text.includes(word));
  });
}

export function presetFromLink(link) {
  const source = link.trim();
  if (!source.startsWith("https://")) throw new Error("A link to a preset starts with https://.");
  return {source};
}
