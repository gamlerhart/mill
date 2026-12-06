package mill.contrib.sbom

import mill.contrib.sbom.CycloneDX.Developer

import java.io.File
import javax.xml.parsers.SAXParserFactory
import javax.xml.XMLConstants
import org.xml.sax.Attributes
import org.xml.sax.helpers.DefaultHandler
import scala.util.Try

/**
 * Reads the `<developers>` listed in the top-level `<project>` of a POM.
 *
 * Coursier doesn't parse the developers of the POMs it reads, so the SBOM reads them from
 * the POMs of the resolved dependencies, which Coursier already downloaded.
 */
private[sbom] object PomDevelopers {

  def read(pom: File): Either[String, Seq[Developer]] = {
    val handler = new Handler
    Try {
      val factory = SAXParserFactory.newInstance()
      factory.setNamespaceAware(true)
      // POMs don't need external entities: don't load them
      factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
      Try(factory.setFeature("http://xml.org/sax/features/external-general-entities", false))
      Try(factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false))
      factory.newSAXParser().parse(pom, handler)
    } match {
      case scala.util.Success(_) => Right(handler.developers.toSeq)
      case scala.util.Failure(e) => Left(s"Couldn't parse ${pom.getPath}: ${e.getMessage}")
    }
  }

  private val DeveloperPath = Seq("project", "developers", "developer")
  private val DeveloperFields = Set("id", "name", "url", "email")

  private final class Handler extends DefaultHandler {
    private val path = scala.collection.mutable.ArrayBuffer[String]()
    private val text = new StringBuilder
    private var developer: Option[Developer] = None
    val developers = scala.collection.mutable.ArrayBuffer[Developer]()

    override def startElement(uri: String, localName: String, qName: String, attributes: Attributes) =
      path.append(elementName(localName, qName))
      if (path.toSeq == DeveloperPath) developer = Some(Developer())
      text.clear()

    override def characters(ch: Array[Char], start: Int, length: Int): Unit =
      text.appendAll(ch, start, length)

    override def endElement(uri: String, localName: String, qName: String): Unit = {
      val name = elementName(localName, qName)
      developer.foreach { current =>
        if (DeveloperFields.contains(name))
          developer = Some(name match {
            case "id" => current.copy(id = text.toString.trim)
            case "name" => current.copy(name = text.toString.trim)
            case "url" => current.copy(url = text.toString.trim)
            case "email" => current.copy(email = text.toString.trim)
          })
      }
      if (path.toSeq == DeveloperPath) developer.foreach(developers.append)
      text.clear()
      path.remove(path.length - 1)
    }

    private def elementName(localName: String, qName: String): String =
      if localName.nonEmpty then localName else qName.substring(qName.lastIndexOf(':') + 1)
  }
}
