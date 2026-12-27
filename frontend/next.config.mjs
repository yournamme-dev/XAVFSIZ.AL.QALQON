const productionBackendOrigin = "https://xavfsiz-al-qalqon.onrender.com";
const backendOrigin = (
  process.env.BACKEND_INTERNAL_URL ||
  (process.env.NODE_ENV === "production" ? productionBackendOrigin : "http://127.0.0.1:8000")
).replace(/\/$/, "");

/** @type {import('next').NextConfig} */
const nextConfig = {
  devIndicators: false,
  async rewrites() {
    return [
      {
        source: "/api/v1/:path*",
        destination: `${backendOrigin}/api/v1/:path*`,
      },
    ];
  },
};

export default nextConfig;
