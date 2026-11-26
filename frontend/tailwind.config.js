/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      fontFamily: {
        sans: ["Inter", "system-ui", "-apple-system", "sans-serif"],
      },
      colors: {
        soc: {
          bg: "#0B0F17",
          panel: "#111827",
          card: "#151E2E",
          border: "#1F2937",
          accent: "#06B6D4",
          blue: "#3B82F6",
        },
      },
    },
  },
  plugins: [],
};
