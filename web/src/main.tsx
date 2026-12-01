import React from "react";
import ReactDOM from "react-dom/client";
import "./styles/base.css";
import Landing from "./Landing";

const el = document.getElementById("root");
if (!el) throw new Error("#root missing from index.html");

ReactDOM.createRoot(el).render(
  <React.StrictMode>
    <Landing />
  </React.StrictMode>,
);
