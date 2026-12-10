import { useEffect } from 'react';

/** The tab's title before login: the product's name, with the box's own name first when it has one. */
export function boxTitle(box: string | undefined): string {
  const b = (box ?? '').trim();
  return b && b !== 'Flintwall' ? `${b} - Flintwall` : 'Flintwall';
}

export function useBoxTitle(box: string | undefined) {
  useEffect(() => {
    document.title = boxTitle(box);
  }, [box]);
}
