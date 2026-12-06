package mill.contrib.sbom

import coursier.core.VariantSelector
import coursier.{Fetch, Resolution, VersionConstraint, core as cs}
import coursier.cache.FileCache
import coursier.maven.MavenRepository
import coursier.util.Task as CsTask
import mill.Task
import mill.api.TaskCtx
import mill.javalib.{BoundDep, JavaModule}
import mill.util.Jvm

/**
 * Report the Java/Scala/Kotlin dependencies in a SBOM.
 * By default, it reports all dependencies in the [[mvnDeps]] and [[runMvnDeps]].
 * Other scopes and unmanaged dependencies are not added to the report.
 *
 * Change this behavior by  overriding [[sbomComponents]]
 */
trait CycloneDXJavaModule extends JavaModule with CycloneDXModule {
  import CycloneDX.*

  /**
   * Lists of all components used for this module.
   * By default, uses the [[mvnDeps]] and [[runMvnDeps]] for the list of components
   */
  def sbomComponents: Task[Seq[Component]] = Task {
    val resolved = resolvedRunMvnDepsDetails()()
    val cache = Jvm.coursierCache(
      Some(summon[TaskCtx]),
      coursierCacheCustomizer(),
      coursierConfigModule().coursierConfig()
    )
    resolvedSbomComponents(resolved, pomDevelopers(resolved.resolution, cache))
  }

  protected def resolvedSbomComponents(
      resolved: Fetch.Result,
      developers: Map[(cs.Module, VersionConstraint), Seq[Developer]]
  ): Seq[Component] = {
    val distinctDeps = resolved.fullDetailedArtifacts0
      .flatMap {
        case (dep, _, _, Some(path)) => Some(dep -> path)
        case _ => None
      }
      // Artifacts.Result.files does eliminate duplicates path: Do the same
      .distinctBy(_._2)
      .map { case (dep, path) =>
        val licenses = findLicenses(resolved.resolution, dep.module, dep.versionConstraint)
        val authors = findDevelopers(resolved.resolution, developers, dep.module, dep.versionConstraint)
        Component.fromDeps(os.Path(path), dep, licenses, authors)
      }
    distinctDeps
  }

  /** Based on [[resolvedRunMvnDeps]], but getting the raw artifacts */
  private def resolvedRunMvnDepsDetails(): Task[Fetch.Result] = Task.Anon {
    val csDep = coursierDependencyTask()
    millResolver().fetchArtifacts(Seq(
      BoundDep(
        dep =
          if (csDep.variantSelector.asConfiguration.contains(cs.Configuration.runtime)) csDep
          else csDep.copy(variantSelector =
            VariantSelector.ConfigurationBased(cs.Configuration.runtime)
          ),
        force = false
      )
    ))
  }

  /**
   * The developers of the resolved projects, as listed in their POM, keyed by module and version.
   *
   * Coursier doesn't read the developers from the POMs it fetches, so we read them ourselves
   * from the POMs of all the resolved projects. Those were already downloaded to the Coursier
   * cache during resolution, so this doesn't download anything again.
   */
  protected def pomDevelopers(resolution: Resolution, cache: FileCache[CsTask])(using ctx: TaskCtx)
      : Map[(cs.Module, VersionConstraint), Seq[Developer]] =
    resolution.projectCache0.flatMap { case ((module, version), (source, _)) =>
      source match
        case m: MavenRepository => Some((module, version) -> pomDevelopers(cache, m, module, version))
        case _ => None
    }

  private def pomDevelopers(
      cache: FileCache[CsTask],
      repo: MavenRepository,
      module: cs.Module,
      version: VersionConstraint
  )(using ctx: TaskCtx): Seq[Developer] = {
    val versionString = version.asString
    // Same URL as the one Coursier fetched the project metadata from
    val pomUrl = repo.urlFor(
      module.organization.value.split('.').toSeq :+
        module.name.value :+
        versionString :+
        s"${module.name.value}-$versionString.pom"
    )
    val result = cache.file(repo.artifactFor(pomUrl, changing = false)).run.unsafeRun()(using cache.ec)
    result match {
      case Right(pom) =>
        PomDevelopers.read(pom) match {
          case Right(developers) => developers
          case Left(error) =>
            ctx.log.debug(s"Ignoring the authors of $module $versionString: $error")
            Seq.empty
        }
      case Left(error) =>
        ctx.log.debug(s"Couldn't read the authors of $module $versionString: $error")
        Seq.empty
    }
  }

  private def findLicenses(
      resolution: Resolution,
      module: cs.Module,
      version: VersionConstraint
  ): Seq[coursier.Info.License] =
    fromProjectOrParent(resolution, module, version)((_, _, proj) => proj.info.licenseInfo)

  /**
   * The developers of a project, falling back to those of its parent project (e.g. a BOM)
   * when the project itself doesn't list any.
   */
  private def findDevelopers(
      resolution: Resolution,
      developers: Map[(cs.Module, VersionConstraint), Seq[Developer]],
      module: cs.Module,
      version: VersionConstraint
  ): Seq[Developer] =
    fromProjectOrParent(resolution, module, version)((m, v, _) => developers.getOrElse(m -> v, Nil))

  /**
   * Looks up the metadata of a project in the resolution, falling back to the metadata of its
   * parent project (if any) when the project itself doesn't provide the requested values.
   */
  private def fromProjectOrParent[A](
      resolution: Resolution,
      module: cs.Module,
      version: VersionConstraint
  )(values: (cs.Module, VersionConstraint, cs.Project) => Seq[A]): Seq[A] = {
    val projects = resolution.projectCache0
    projects.get(module -> version) match
      case None => Seq.empty
      case Some((_, proj)) =>
        val found = values(module, version, proj)
        if (found.nonEmpty) {
          found
        } else {
          proj.parent0
            .map((pm, v) => fromProjectOrParent(resolution, pm, v)(values))
            .getOrElse(Seq.empty)
        }
  }

}
