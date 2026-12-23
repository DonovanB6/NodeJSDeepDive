const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const https = require("https");

const express = require("express");
const bodyParser = require("body-parser");
const mongoose = require("mongoose");
const session = require("express-session");
const mongodbStore = require("connect-mongodb-session")(session);
const csrf = require("csurf");
const flash = require("connect-flash");
const multer = require("multer");
const helmet = require("helmet");
const compression = require("compression");
const morgan = require("morgan");

const errorController = require("./controllers/error");
const User = require("./models/user");

for (const name of ["MONGO_USER", "MONGO_PASS", "MONGO_DEFAULT_DB", "SESSION_SECRET", "STRIPE_KEY"]) {
  if (!process.env[name]) {
    throw new Error(`Set ${name} (see .env.example)`);
  }
}

// Strips query operators such as {"$ne": null} from anything a request puts in a filter.
mongoose.set("sanitizeFilter", true);

const MONGODB_URI = `mongodb+srv://${process.env.MONGO_USER}:${process.env.MONGO_PASS}@node-complete.ioxmksj.mongodb.net/${process.env.MONGO_DEFAULT_DB}`;

const app = express();
const store = new mongodbStore({
  uri: MONGODB_URI,
  collection: "sessions",
});
const csrfProtection = csrf();

//const privateKey = fs.readFileSync("server.key");
//const certificate = fs.readFileSync("server.cert");

// The stored extension comes from this list, never from the uploaded file name.
const IMAGE_EXTENSIONS = {
  "image/png": ".png",
  "image/jpg": ".jpg",
  "image/jpeg": ".jpg",
};

const fileStorage = multer.diskStorage({
  destination: (req, file, cb) => {
    cb(null, "images");
  },
  filename: (req, file, cb) => {
    cb(null, crypto.randomUUID() + IMAGE_EXTENSIONS[file.mimetype]);
  },
});

const fileFilter = (req, file, cb) => {
  cb(null, Object.hasOwn(IMAGE_EXTENSIONS, file.mimetype));
};

app.set("view engine", "ejs");
app.set("views", "views");

const adminRoutes = require("./routes/admin");
const shopRoutes = require("./routes/shop");
const authRoutes = require("./routes/auth");

const accessLogStream = fs.createWriteStream(
  path.join(__dirname, "access.log"),
  { flags: "a" }
);

app.use(helmet());
app.use(compression());
app.use(morgan("combined", { stream: accessLogStream }));

app.use(bodyParser.urlencoded({ extended: false }));
app.use(express.static(path.join(__dirname, "public")));
app.use("/images", express.static(path.join(__dirname, "images")));
app.use(
  session({
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    store: store,
    cookie: { httpOnly: true, sameSite: "lax", secure: "auto" },
  })
);

// Only signed-in users can upload. This has to run before the CSRF check, which reads the form body.
const upload = multer({
  storage: fileStorage,
  fileFilter,
  limits: { fileSize: 5 * 1024 * 1024 },
}).single("image");
app.use("/admin", (req, res, next) =>
  req.session.isLoggedIn ? upload(req, res, next) : next()
);

app.use(csrfProtection);

app.use(flash());

app.use((req, res, next) => {
  res.locals.isAuthenticated = req.session.isLoggedIn;
  res.locals.csrfToken = req.csrfToken();
  next();
});

app.use((req, res, next) => {
  if (!req.session.user) {
    return next();
  }
  User.findById(req.session.user._id)
    .then((user) => {
      if (!user) {
        return next();
      }
      req.user = user;
      next();
    })
    .catch((err) => {
      next(new Error(err));
    });
});

app.use("/admin", adminRoutes);
app.use(shopRoutes);
app.use(authRoutes);

app.use("/500", errorController.get500);

app.use(errorController.get404);

app.use((error, req, res, next) => {
  res.status(404).render("500", {
    pageTitle: "Error",
    path: "/500",
    isAuthenticated: req.session.isLoggedIn,
  });
});

mongoose
  .connect(MONGODB_URI)
  .then((result) => {
    // https
    //   .createServer({ key: privateKey, cert: certificate }, app)
    app.listen(process.env.PORT || 3000);
  })
  .catch((err) => {
    console.log(err);
  });
