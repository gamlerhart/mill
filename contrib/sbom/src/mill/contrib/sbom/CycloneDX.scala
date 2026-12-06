package mill.contrib.sbom

import coursier.Dependency
import os.Path
import upickle.default.macroRW
import upickle.default.ReadWriter

import java.math.BigInteger
import java.security.MessageDigest
import java.time.Instant
import java.util.UUID

object CycloneDX {
  case class SbomJson(
      bomFormat: String,
      specVersion: String,
      serialNumber: String,
      version: Int,
      metadata: MetaData,
      components: Seq[Component]
  )

  case class MetaData(timestamp: String = Instant.now().toString)

  case class ComponentHash(alg: String, content: String)

  case class LicenseHolder(license: License)

  case class License(name: String, url: Option[String] = None)

  /**
   * A developer of a dependency, as listed in the metadata of the dependency (its POM).
   * Only the fields found in the metadata are set, the others are empty.
   */
  case class Developer(id: String = "", name: String = "", url: String = "", email: String = "")

  /**
   * The author of a component, following the CycloneDX `organizationalContact` type.
   * Fields left as [[None]] are omitted from the generated SBOM.
   */
  case class OrganizationalContact(
      name: String,
      email: Option[String] = None,
      phone: Option[String] = None
  )

  object OrganizationalContact {
    def fromDeveloper(developer: Developer): OrganizationalContact =
      OrganizationalContact(
        // Some POMs only specify an id
        name = if developer.name.nonEmpty then developer.name else developer.id,
        email = Option(developer.email).filter(_.nonEmpty)
      )
  }

  case class Component(
      `type`: String,
      `bom-ref`: String,
      purl: String,
      group: String,
      name: String,
      version: String,
      description: String,
      licenses: Seq[LicenseHolder],
      authors: Seq[OrganizationalContact],
      hashes: Seq[ComponentHash]
  )

  object Component {
    def fromDeps(
        path: Path,
        dep: Dependency,
        licenses: Seq[coursier.Info.License],
        developers: Seq[Developer]
    ): Component = {
      val compLicenses = licenses.map { lic =>
        LicenseHolder(License(lic.name, lic.url))
      }
      val compAuthors = developers.map(OrganizationalContact.fromDeveloper)
      // Package URL (purl) per https://github.com/package-url/purl-spec
      // Format: pkg:<type>/<namespace>/<name>@<version>?<qualifiers>
      val purl =
        s"pkg:maven/${dep.module.organization.value}/${dep.module.name.value}@${dep.version}?type=jar"
      Component(
        "library",
        purl,
        purl,
        dep.module.organization.value,
        dep.module.name.value,
        dep.version,
        dep.module.orgName,
        compLicenses,
        compAuthors,
        Seq(ComponentHash("SHA-256", sha256(path)))
      )
    }
  }

  implicit val sbomRW: ReadWriter[SbomJson] = macroRW
  implicit val metaRW: ReadWriter[MetaData] = macroRW
  implicit val componentHashRW: ReadWriter[ComponentHash] = macroRW
  // Writing components with this always writes the (possibly empty) `authors` field
  private val componentWithAuthorsRW: ReadWriter[Component] = macroRW

  /** ReadWriter for components, which omits the `authors` field when there are no authors */
  implicit val componentRW: ReadWriter[Component] = ReadWriter
    .join[ujson.Value]
    .bimap[Component](
      component => {
        val json = upickle.default.writeJs(component)(using componentWithAuthorsRW)
        if (component.authors.isEmpty) json.obj.remove("authors")
        json
      },
      json => upickle.default.read[Component](json)(using componentWithAuthorsRW)
    )
  implicit val licenceHolderRW: ReadWriter[LicenseHolder] = macroRW
  implicit val licenceRW: ReadWriter[License] = macroRW
  implicit val organizationalContactRW: ReadWriter[OrganizationalContact] = macroRW

  private def sha256(f: Path): String = {
    val md = MessageDigest.getInstance("SHA-256")
    val fileContent = os.read.bytes(f)
    val digest = md.digest(fileContent)
    String.format("%0" + (digest.length << 1) + "x", BigInteger(1, digest))
  }

  case class SbomHeader(serialNumber: UUID, timestamp: Instant)

}
