package mill.contrib.sbom

import coursier.core.VariantSelector
import coursier.{Fetch, Resolution, VersionConstraint, core as cs}
import mill.Task
import mill.javalib.{BoundDep, JavaModule}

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
    resolvedSbomComponents(resolved)
  }

  protected def resolvedSbomComponents(resolved: Fetch.Result): Seq[Component] = {
    val distinctDeps = resolved.fullDetailedArtifacts0
      .flatMap {
        case (dep, _, _, Some(path)) => Some(dep -> path)
        case _ => None
      }
      // Artifacts.Result.files does eliminate duplicates path: Do the same
      .distinctBy(_._2)
      .map { case (dep, path) =>
        val licenses = findLicenses(resolved.resolution, dep.module, dep.versionConstraint)
        val developers = findDevelopers(resolved.resolution, dep.module, dep.versionConstraint)
        Component.fromDeps(os.Path(path), dep, licenses, developers)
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

  private def findLicenses(
      resolution: Resolution,
      module: coursier.core.Module,
      version: VersionConstraint
  ): Seq[coursier.Info.License] =
    fromProjectOrParent(resolution, module, version)(_.info.licenseInfo)

  /** The developers listed in the metadata of the project, when available */
  private def findDevelopers(
      resolution: Resolution,
      module: coursier.core.Module,
      version: VersionConstraint
  ): Seq[coursier.Info.Developer] =
    fromProjectOrParent(resolution, module, version)(_.info.developers)

  /**
   * Find meta-data of the project, When nothing found, recursively try the parent
   * project to try find the meta-data there.
   */
  private def fromProjectOrParent[A](
      resolution: Resolution,
      module: coursier.core.Module,
      version: VersionConstraint
  )(values: coursier.core.Project => Seq[A]): Seq[A] = {
    val projects = resolution.projectCache0
    projects.get(module -> version) match
      case None => Seq.empty
      case Some((_, proj)) =>
        val found = values(proj)
        if (found.nonEmpty) {
          found
        } else {
          proj.parent0
            .map((pm, v) => fromProjectOrParent(resolution, pm, v)(values))
            .getOrElse(Seq.empty)
        }
  }

}
