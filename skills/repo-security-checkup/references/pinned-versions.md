## When a pinned version misses security updates

`old-runtime`, `ended-runtime`, `frozen-packages`, `no-updates` and `trusted-certificate` come from Dockerfiles, workflows and version files.

- Look at what the file is for, such as an image that runs on a server, or only tests, and say so as your own reading. The first one goes first.
- **`old-runtime`**: raise it to the version in the name or a later one of the same series. When several files name a version of Node.js, raise them together. **`ended-runtime`**: another series can break the project, so ask before you change it, and run the tests.
- **`frozen-packages`**: somebody fixed the day on purpose, mostly so that every build gives the same image. Offer a newer day, not to remove it, and something that moves it regularly.
- **`no-updates`**: offer an entry for `docker` in `.github/dependabot.yml`, with the folders of the Dockerfiles. Raising the images once does not solve it.
- **`trusted-certificate`**: ask whose it is. Whoever has its key can read what the image sends, so it belongs only in images that run behind that proxy. Offer to hand it over when the image is built, instead of committing it. Never remove it on your own: the build may fail without it.
- A new version in the file changes nothing that already runs. Say that the image has to be built and put into use again.
