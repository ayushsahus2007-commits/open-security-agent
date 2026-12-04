const inspectForms = markup => {
  const doc = new DOMParser().parseFromString(markup, "text/html");
  const getElements = Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, "elements").get;
  const getMethod = Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, "method").get;
  const forms = Array.from(doc.querySelectorAll("form"), (form, index) => {
    const controls = Array.from(getElements.call(form));
    const submitters = controls.filter(el =>
      ["button", "input"].includes(el.localName) && ["submit", "image"].includes(el.type) && !el.matches(":disabled"));
    // Image inputs are historically excluded from form.elements.
    for (const image of doc.querySelectorAll('input[type="image" i]')) {
      if (image.form === form && !image.matches(":disabled") && !submitters.includes(image)) submitters.push(image);
    }
    const methods = new Set([getMethod.call(form).toLowerCase()]);
    for (const s of submitters) {
      if (s.hasAttribute("formmethod")) methods.add(s.formMethod.toLowerCase());
    }
    const hasPassword = controls.some(el => el.localName === "input" && el.type === "password"
        && !!el.name && !el.matches(":disabled"));
    return {form: index + 1, methods: Array.from(methods).sort(),
            named_password: hasPassword, review_query_submission: hasPassword && methods.has("get")};
  });
  return {forms, embedded_frames: doc.querySelectorAll("iframe").length};
};
