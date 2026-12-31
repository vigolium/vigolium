import { useEffect, useState } from "react";
import { ArrowUp } from "lucide-react";
import { prefersReducedMotion, usePresence } from "../motion";

export default function BackToTop() {
  const [visible, setVisible] = useState(false);

  useEffect(() => {
    const onScroll = () => setVisible(window.scrollY > 400);
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => window.removeEventListener("scroll", onScroll);
  }, []);

  const { mounted, closing } = usePresence(visible, 160);
  if (!mounted) return null;

  return (
    <button
      className="backtop"
      data-closing={closing || undefined}
      inert={closing}
      onClick={() => window.scrollTo({ top: 0, behavior: prefersReducedMotion() ? "auto" : "smooth" })}
      aria-label="Back to top"
    >
      <ArrowUp size={14} />
      Back to top
    </button>
  );
}
